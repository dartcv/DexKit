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

//! `DexItem::IsParametersMatched`.

use super::annotation::annotations_match;
use super::class::class_matches;
use super::{in_count_range, MatchCtx, MatchResult};
use crate::schema::ParametersMatcher;

/// `IsParametersMatched`: the parameter count must be in `parameter_count`; with
/// `parameters`, there must be exactly one entry per parameter, each matching the parameter
/// type (an entry without a type matcher, the Kotlin `null`, accepts any) and the
/// parameter's annotations. A parameter past the method's annotation list has no
/// annotations to match and fails an annotations matcher, as in C++.
pub fn parameters_match(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: Option<ParametersMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let item = ctx.item;
    let Some(method) = item.dex().try_method(method_idx) else {
        return Ok(false);
    };
    let type_list = item.proto_parameters(u32::from(method.proto_idx));
    let type_list_size = type_list.len();
    if !in_count_range(type_list_size, m.parameter_count()) {
        return Ok(false);
    }
    if let Some(parameters) = m.parameters() {
        if type_list_size != parameters.len() {
            return Ok(false);
        }
        // Read on the first annotations matcher (`method_parameter_annotations[method_idx]`).
        let mut annotation_sets = None;
        for (i, parameter_matcher) in parameters.iter().enumerate() {
            let Some(type_idx) = type_list.get(i) else {
                return Ok(false);
            };
            if !class_matches(ctx, u32::from(type_idx), parameter_matcher.parameter_type())? {
                return Ok(false);
            }
            if let Some(annotations) = parameter_matcher.annotations() {
                let sets = annotation_sets.get_or_insert_with(|| {
                    crate::getters::parameter_annotation_sets(item, method_idx)
                });
                let Some(&set) = sets.get(i) else {
                    return Ok(false);
                };
                if !annotations_match(ctx, set, Some(annotations))? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use flatbuffers::WIPOffset;

    use crate::matcher::test_support::*;
    use crate::schema::*;

    /// `parameters` with one matcher per entry (`None`: an empty `ParameterMatcher`, the
    /// Kotlin `null` entry) and an optional count range.
    fn params_query(types: &[Option<&'static str>], count: Option<(i32, i32)>) -> Vec<u8> {
        let types = types.to_vec();
        method_query(move |b| {
            let entries: Vec<WIPOffset<ParameterMatcher<'_>>> = types
                .iter()
                .map(|t| {
                    let parameter_type = t.map(|t| class_named(b, t));
                    ParameterMatcher::create(
                        b,
                        &ParameterMatcherArgs {
                            parameter_type,
                            ..Default::default()
                        },
                    )
                })
                .collect();
            let parameters = Some(b.create_vector(&entries));
            let parameter_count = count.map(|(min, max)| range(b, min, max));
            let parameters = Some(ParametersMatcher::create(
                b,
                &ParametersMatcherArgs {
                    parameters,
                    parameter_count,
                },
            ));
            MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    parameters,
                    ..Default::default()
                },
            )
        })
    }

    #[test]
    fn parameters_any_null_entry_matches_any_type() {
        let kit = demo();
        let play = "Lorg/luckypray/dexkit/demo/PlayActivity;";
        let (item, roll) = method_by_shorty(kit, play, "VZ");
        let (_, on_create) = method_in(kit, play, "onCreate");
        let hit = |idx, q: &[u8]| method_hit(kit, &item, idx, q);
        // rollDice(boolean), onCreate(Bundle): a null entry accepts either.
        assert!(hit(roll, &params_query(&[None], None)));
        assert!(hit(on_create, &params_query(&[None], None)));
        assert!(hit(roll, &params_query(&[Some("boolean")], None)));
        assert!(!hit(roll, &params_query(&[Some("int")], None)));
        assert!(hit(
            on_create,
            &params_query(&[Some("android.os.Bundle")], None)
        ));
        // The entries fix the parameter count.
        assert!(!hit(roll, &params_query(&[None, None], None)));
        assert!(!hit(roll, &params_query(&[], None)));
        assert!(hit(roll, &params_query(&[None], Some((1, 1)))));
        assert!(!hit(roll, &params_query(&[None], Some((2, 3)))));
    }
}
