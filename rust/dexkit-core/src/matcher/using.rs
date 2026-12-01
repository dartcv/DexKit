// DexKit - An high-performance runtime parsing library for dex
// implemented in Rust.
// Copyright (C) 2022-2023 LuckyPray
// https://github.com/LuckyPray/DexKit
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation, either
// version 3 of the License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.
// <https://github.com/LuckyPray/DexKit/blob/master/LICENSE>.

//! What a method uses and who uses it: `IsMethodUsingStringsMatched` (and the keyword set the
//! class and annotation `using_strings` share), `IsUsingFieldsMatched` / `IsUsingFieldMatched`,
//! `IsInvokingMethodsMatched`, `IsCallMethodsMatched` and the method-reference rows of
//! `IsFieldGetMethodsMatched` / `IsFieldPutMethodsMatched`.

use std::rc::Rc;

use flatbuffers::Table;

use super::cache::{table_key, CacheScope};
use super::field::field_matches;
use super::method::method_matches;
use super::{hungarian, in_count_range, MatchCtx, MatchResult, Vec_};
use crate::index::keyword_trie::EmptyHits;
use crate::index::{decode_field_use, MethodReference};
use crate::schema::{
    MatchType, MethodMatcher, MethodsMatcher, StringMatchType, StringMatcher, UsingFieldMatcher,
    UsingType,
};
use crate::string_match::{normalize_similar_regex, StringPredicate, StringTest};
use crate::DexItem;

// ---- using_strings -----------------------------------------------------------------------

/// A `using_strings` list prepared once per query (the `*UsingStringsKeywords` caches).
///
/// When a matcher has no value (`!CanUseKeywordUsingStringsMatchers`), every matcher must
/// accept one of the strings (`IsStringMatched`; a valueless one accepts any, so it only needs
/// a string to exist). Otherwise C++ runs the keyword trie: the matchers become keywords
/// (deduplicated by their normalized text, the match type of the last one with that text
/// winning, each keeping its own `ignore_case`), and every keyword must be hit by some string
/// under its match type. A trie hit of a keyword in a string is an occurrence of it (ASCII
/// case-folded if `ignore_case`), so "hit under the match type" is a [`StringPredicate`] with
/// that type. The empty keyword counts as hit when one of the strings is the empty string
/// (`empty_string_id`), and wherever the trie reports it under its type ([`EmptyHits`]).
pub(crate) enum UsingStrings {
    Each(Vec<StringPredicate<'static>>),
    Keywords(Vec<Keyword>),
}

/// One distinct keyword.
pub(crate) enum Keyword {
    /// One predicate per `ignore_case` asked for.
    Text(Vec<StringPredicate<'static>>),
    /// The empty one, with its match type and, under a type that can accept them, its hits.
    Empty(StringMatchType, Option<EmptyHits>),
}

impl Keyword {
    /// Whether the string `s` hits the keyword; `is_empty`: its id is `empty_string_id`.
    fn matches(&self, s: &[u8], is_empty: bool) -> bool {
        match self {
            Keyword::Text(predicates) => predicates.iter().any(|p| p.matches(s)),
            Keyword::Empty(ty, hits) => {
                is_empty || hits.as_ref().is_some_and(|h| h.any_satisfies(*ty, s))
            }
        }
    }
}

impl UsingStrings {
    pub(crate) fn new<'a>(matchers: Vec_<'a, StringMatcher<'a>>) -> Self {
        if !matchers.iter().all(|m| m.value().is_some()) {
            return UsingStrings::Each(
                matchers
                    .iter()
                    .map(|m| StringPredicate::from_matcher(&m).into_owned())
                    .collect(),
            );
        }
        // (text, last match type, ignore_case variants seen)
        let mut entries: Vec<(&'a [u8], StringMatchType, [bool; 2])> = Vec::new();
        for m in matchers {
            let Some(value) = m.value() else { continue };
            let (value, match_type) = normalize_similar_regex(value.as_bytes(), m.match_type());
            let variant = usize::from(m.ignore_case());
            match entries.iter_mut().find(|(v, _, _)| *v == value) {
                Some(entry) => {
                    entry.1 = match_type;
                    entry.2[variant] = true;
                }
                None => {
                    let mut seen = [false; 2];
                    seen[variant] = true;
                    entries.push((value, match_type, seen));
                }
            }
        }
        let all: Vec<&[u8]> = entries.iter().map(|e| e.0).collect();
        let keyword = |(value, match_type, seen): (&'a [u8], StringMatchType, [bool; 2])| {
            if value.is_empty() {
                let observable =
                    [StringMatchType::EndWith, StringMatchType::Contains].contains(&match_type);
                let hits = observable.then(|| EmptyHits::new(all.iter().copied()));
                return Keyword::Empty(match_type, hits);
            }
            let variants = [false, true]
                .into_iter()
                .filter(|&ic| seen[usize::from(ic)]);
            let predicate = |ic| StringPredicate::new(value, match_type, ic).into_owned();
            Keyword::Text(variants.map(predicate).collect())
        };
        UsingStrings::Keywords(entries.into_iter().map(keyword).collect())
    }

    /// The prepared list of `matchers`, the `using_strings` of `owner`, from the cache.
    pub(crate) fn cached<'a>(
        ctx: &MatchCtx<'_>,
        scope: CacheScope,
        owner: &Table<'a>,
        matchers: Vec_<'a, StringMatcher<'a>>,
    ) -> Rc<Self> {
        ctx.cache
            .get_or_insert(scope, table_key(owner), || UsingStrings::new(matchers))
    }

    /// Whether the strings `ids` of `item` satisfy the list.
    pub(crate) fn matches(&self, item: &DexItem, ids: impl Iterator<Item = u32> + Clone) -> bool {
        match self {
            UsingStrings::Each(predicates) => predicates
                .iter()
                .all(|p| ids.clone().any(|id| p.matches(item.string(id)))),
            UsingStrings::Keywords(keywords) => {
                let mut remaining = keywords.len();
                if remaining == 0 {
                    return true;
                }
                // Up to 64 keywords (every real query) without allocating per candidate.
                let mut small = [false; 64];
                let mut large = Vec::new();
                let hit: &mut [bool] = if keywords.len() <= small.len() {
                    &mut small[..keywords.len()]
                } else {
                    large.resize(keywords.len(), false);
                    &mut large
                };
                let empty_string_id = item.empty_string_id();
                for id in ids {
                    let s = item.string(id);
                    let is_empty = id == empty_string_id;
                    for (k, keyword) in keywords.iter().enumerate() {
                        if hit[k] {
                            continue;
                        }
                        if keyword.matches(s, is_empty) {
                            hit[k] = true;
                            remaining -= 1;
                            if remaining == 0 {
                                return true;
                            }
                        }
                    }
                }
                false
            }
        }
    }
}

/// `IsMethodUsingStringsMatched`: the `const-string` operands of the method, or the root
/// string candidates a find task proved for this list (`MatchScope`, see
/// [`MatchCtx::with_root_strings`]).
pub fn method_using_strings_match(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: &MethodMatcher<'_>,
) -> bool {
    let Some(matchers) = m.using_strings() else {
        return true;
    };
    if let Some(hits) = ctx.proven_strings(&matchers, false) {
        return hits.has(method_idx as usize);
    }
    let item = ctx.item;
    let using = UsingStrings::cached(ctx, CacheScope::MethodUsingStrings, &m._tab, matchers);
    match item.method_using_strings() {
        Some(table) => using.matches(item, table.get(method_idx as usize).iter().copied()),
        None => using.matches(item, item.method_using_string_ids(method_idx).into_iter()),
    }
}

// ---- using_fields ------------------------------------------------------------------------

/// `IsUsingFieldsMatched`: every matcher needs a distinct field use (`iget*`/`iput*`/
/// `sget*`/`sput*` operand, one per instruction) it accepts. Without the
/// `kMethodUsingField` table (C++ `DEXKIT_CHECK`s it) the method uses nothing.
pub fn using_fields_match(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: &MethodMatcher<'_>,
) -> MatchResult {
    let Some(matchers) = m.using_fields() else {
        return Ok(true);
    };
    let uses = ctx
        .item
        .method_using_fields()
        .map_or(&[][..], |t| t.get(method_idx as usize));
    let count = hungarian(uses.len(), matchers.len(), |j, i| {
        using_field_matches(ctx, decode_field_use(uses[j]), Some(matchers.get(i)))
    })?;
    Ok(count == matchers.len())
}

/// `IsUsingFieldMatched`: the use kind and the field. Without a field matcher any use
/// matches, whatever `using_type` says.
pub fn using_field_matches(
    ctx: &MatchCtx<'_>,
    (field_idx, is_get): (u32, bool),
    m: Option<UsingFieldMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    if let Some(field) = m.field() {
        let ty = if is_get {
            UsingType::Get
        } else {
            UsingType::Put
        };
        if ty != m.using_type() && m.using_type() != UsingType::Any {
            return Ok(false);
        }
        if !field_matches(ctx, field_idx, Some(field))? {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---- invoking_methods / method_callers / get_methods / put_methods ----------------------

/// `IsInvokingMethodsMatched`: over the `invoke-*` method operands of the method (one per
/// instruction, methods of this dex, matched through their cross-dex binding). Without the
/// `kMethodInvoking` table (C++ `DEXKIT_CHECK`s it) the method invokes nothing.
pub fn invokes_match(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: Option<MethodsMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let invoking = ctx
        .item
        .method_invokings()
        .map_or(&[][..], |t| t.get(method_idx as usize));
    methods_list_match(
        ctx,
        invoking.len(),
        &m,
        |j, name| ctx.item.method_name_matches(u32::from(invoking[j]), name),
        |j, matcher| method_matches(ctx, u32::from(invoking[j]), Some(matcher)),
    )
}

/// `IsCallMethodsMatched`: over the `(dex, method)` callers of the method (the aggregated
/// `method_caller_ids`). Without the table (C++ `DEXKIT_CHECK`s it) nothing calls it.
pub fn callers_match(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: Option<MethodsMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let callers = ctx
        .item
        .method_callers()
        .map_or(&[][..], |t| t.get(method_idx as usize));
    method_refs_match(ctx, callers, m)
}

/// The shared body of `IsCallMethodsMatched`, `IsFieldGetMethodsMatched` and
/// `IsFieldPutMethodsMatched` over `(dex, method)` rows.
pub(crate) fn method_refs_match(
    ctx: &MatchCtx<'_>,
    refs: &[MethodReference],
    m: MethodsMatcher<'_>,
) -> MatchResult {
    let named = |j: usize, name: &StringTest<'_>| {
        let item = ctx.dexes.dex_item(refs[j].dex);
        item.is_some_and(|item| item.method_name_matches(refs[j].idx, name))
    };
    methods_list_match(ctx, refs.len(), &m, named, |j, matcher| {
        method_ref_matches(ctx, refs[j], matcher)
    })
}

/// `IsMethodMatched` on `(dex, method)`: here if it is this dex, else on that dex. A dex id
/// naming no dex matches nothing.
fn method_ref_matches(ctx: &MatchCtx<'_>, r: MethodReference, m: MethodMatcher<'_>) -> MatchResult {
    if r.dex == ctx.item.id() {
        return method_matches(ctx, r.idx, Some(m));
    }
    match ctx.dexes.dex_item(r.dex) {
        Some(item) => method_matches(&ctx.on(item), r.idx, Some(m)),
        None => Ok(false),
    }
}

/// The `MethodsMatcher` body the four method lists share: the size must be in
/// `method_count`, and every method matcher needs a distinct target it accepts (all of them
/// for `Equal`). A single matcher takes the first target it accepts (the C++ one-row fast
/// path, which `IsFieldGet/PutMethodsMatched` lack but which gives the solver's answer), and
/// its name is read once for all of them: `named` is the check of the name that `judge` begins
/// with.
fn methods_list_match(
    ctx: &MatchCtx<'_>,
    targets: usize,
    m: &MethodsMatcher<'_>,
    named: impl Fn(usize, &StringTest<'_>) -> bool,
    mut judge: impl FnMut(usize, MethodMatcher<'_>) -> MatchResult,
) -> MatchResult {
    if !in_count_range(targets, m.method_count()) {
        return Ok(false);
    }
    if let Some(matchers) = m.methods() {
        if matchers.len() > targets {
            return Ok(false);
        }
        if matchers.len() == 1 {
            let required = matchers.get(0);
            let name = StringTest::new(required.method_name().as_ref());
            // At the depth limit `judge` fails, whatever the name.
            ctx.nested()?;
            for j in 0..targets {
                if named(j, &name) && judge(j, required)? {
                    return Ok(m.match_type() != MatchType::Equal || targets == 1);
                }
            }
            return Ok(false);
        }
        let count = hungarian(targets, matchers.len(), |j, i| judge(j, matchers.get(i)))?;
        if count != matchers.len() {
            return Ok(false);
        }
        if m.match_type() == MatchType::Equal && count != targets {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use flatbuffers::WIPOffset;

    use crate::matcher::test_support::*;
    use crate::schema::*;

    const PLAY: &str = "Lorg/luckypray/dexkit/demo/PlayActivity;";
    /// The types of `PlayActivity.resultText` and `PlayActivity.handler`.
    const TEXT_VIEW: &str = "android.widget.TextView";
    const HANDLER: &str = "android.os.Handler";

    /// `using_fields` with one `{ field { type }, using_type }` per entry (`None`: no field).
    /// R8 renames the demo's fields; their types are kept.
    fn using_fields_query(uses: &[(Option<&'static str>, UsingType)]) -> Vec<u8> {
        let uses = uses.to_vec();
        method_query(move |b| {
            let entries: Vec<WIPOffset<UsingFieldMatcher<'_>>> = uses
                .iter()
                .map(|&(name, using_type)| {
                    let field = name.map(|n| field_typed(b, n));
                    UsingFieldMatcher::create(b, &UsingFieldMatcherArgs { field, using_type })
                })
                .collect();
            let using_fields = Some(b.create_vector(&entries));
            MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    using_fields,
                    ..Default::default()
                },
            )
        })
    }

    #[test]
    fn using_field_put_only() {
        let kit = demo();
        let (item, on_create) = method_in(kit, PLAY, "onCreate");
        let (_, roll) = method_by_shorty(kit, PLAY, "VZ");
        let hit = |idx, q: &[u8]| method_hit(kit, &item, idx, q);
        use UsingType as U;
        // onCreate writes `resultText = findViewById(...)`; rollDice reads it.
        assert!(hit(
            on_create,
            &using_fields_query(&[(Some(TEXT_VIEW), U::Put)])
        ));
        assert!(!hit(
            on_create,
            &using_fields_query(&[(Some(TEXT_VIEW), U::Get)])
        ));
        assert!(hit(roll, &using_fields_query(&[(Some(TEXT_VIEW), U::Get)])));
        assert!(!hit(
            roll,
            &using_fields_query(&[(Some(TEXT_VIEW), U::Put)])
        ));
        assert!(hit(
            on_create,
            &using_fields_query(&[(Some(TEXT_VIEW), U::Any)])
        ));
        assert!(hit(roll, &using_fields_query(&[(Some(TEXT_VIEW), U::Any)])));
        // Each matcher needs its own use: onCreate writes resultText once.
        let twice = [(Some(TEXT_VIEW), U::Put), (Some(TEXT_VIEW), U::Put)];
        assert!(!hit(on_create, &using_fields_query(&twice)));
        let both = [(Some(TEXT_VIEW), U::Put), (Some(HANDLER), U::Put)];
        assert!(hit(on_create, &using_fields_query(&both)));
        // Without a field matcher, a matcher takes any use whatever its using type.
        assert!(hit(roll, &using_fields_query(&[(None, U::Put)])));
    }

    /// `invoking_methods` (or `method_callers`) with one `{ public static int, using_strings
    /// [Equal s] }` matcher per string.
    fn invokes_query(
        callers: bool,
        strings: &[&'static str],
        match_type: MatchType,
        count: Option<(i32, i32)>,
    ) -> Vec<u8> {
        let strings = strings.to_vec();
        method_query(move |b| {
            let entries: Vec<WIPOffset<MethodMatcher<'_>>> = strings
                .iter()
                .map(|s| {
                    let using_strings = eq(b, s);
                    let using_strings = Some(b.create_vector(&[using_strings]));
                    let modifiers = Some(AccessFlagsMatcher::create(
                        b,
                        &AccessFlagsMatcherArgs {
                            flags: 0x0009,
                            match_type: MatchType::Contains,
                        },
                    ));
                    let return_type = Some(class_named(b, "int"));
                    MethodMatcher::create(
                        b,
                        &MethodMatcherArgs {
                            modifiers,
                            return_type,
                            using_strings,
                            ..Default::default()
                        },
                    )
                })
                .collect();
            let methods = Some(b.create_vector(&entries));
            let method_count = count.map(|(min, max)| range(b, min, max));
            let invokes = Some(MethodsMatcher::create(
                b,
                &MethodsMatcherArgs {
                    methods,
                    match_type,
                    method_count,
                },
            ));
            let (invoking_methods, method_callers) = if callers {
                (None, invokes)
            } else {
                (invokes, None)
            };
            MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    invoking_methods,
                    method_callers,
                    ..Default::default()
                },
            )
        })
    }

    #[test]
    fn invokes_contains_count_range() {
        let kit = demo();
        let (item, roll) = method_by_shorty(kit, PLAY, "VZ");
        let invokes = item.method_invokings().unwrap().get(roll as usize).len() as i32;
        assert!(invokes > 1);
        let hit = |q: &[u8]| method_hit(kit, &item, roll, q);
        use MatchType as M;
        // rollDice calls RandomUtil.getRandomDice(), a `public static int` method using
        // "getRandomDice: " (KtReadMeTest).
        let dice = &["getRandomDice: "];
        assert!(hit(&invokes_query(false, dice, M::Contains, None)));
        assert!(hit(&invokes_query(
            false,
            dice,
            M::Contains,
            Some((invokes, invokes))
        )));
        assert!(hit(&invokes_query(
            false,
            dice,
            M::Contains,
            Some((1, 100))
        )));
        assert!(!hit(&invokes_query(
            false,
            dice,
            M::Contains,
            Some((0, invokes - 1))
        )));
        // It calls other methods too.
        assert!(!hit(&invokes_query(false, dice, M::Equal, None)));
        assert!(!hit(&invokes_query(
            false,
            &["getRandomDice"],
            M::Contains,
            None
        )));
        // One invoke per matcher: getRandomDice is called once.
        let twice = &["getRandomDice: ", "getRandomDice: "];
        assert!(!hit(&invokes_query(false, twice, M::Contains, None)));
        // And no `public static int` method using the string calls rollDice.
        assert!(!hit(&invokes_query(true, dice, M::Contains, None)));
        // getRandomDice's callers: rollDice (boolean -> void) only.
        let (util, dice_idx) = method_by_shorty(kit, "Lorg/luckypray/dexkit/demo/RandomUtil;", "I");
        let rolled = method_query(|b| {
            let roll = {
                let parameters = {
                    let boolean = class_named(b, "boolean");
                    let p = ParameterMatcher::create(
                        b,
                        &ParameterMatcherArgs {
                            parameter_type: Some(boolean),
                            ..Default::default()
                        },
                    );
                    let parameters = Some(b.create_vector(&[p]));
                    Some(ParametersMatcher::create(
                        b,
                        &ParametersMatcherArgs {
                            parameters,
                            ..Default::default()
                        },
                    ))
                };
                let declaring_class =
                    Some(class_named(b, "org.luckypray.dexkit.demo.PlayActivity"));
                MethodMatcher::create(
                    b,
                    &MethodMatcherArgs {
                        declaring_class,
                        parameters,
                        ..Default::default()
                    },
                )
            };
            let methods = Some(b.create_vector(&[roll]));
            let method_count = Some(range(b, 1, 1));
            let method_callers = Some(MethodsMatcher::create(
                b,
                &MethodsMatcherArgs {
                    methods,
                    match_type: MatchType::Equal,
                    method_count,
                },
            ));
            MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    method_callers,
                    ..Default::default()
                },
            )
        });
        assert!(method_hit(kit, &util, dice_idx, &rolled));
    }
}
