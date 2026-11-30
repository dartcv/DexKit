package a;

import java.lang.annotation.*;

/** At run time too: d8 drops the annotations of the other retentions. */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE_PARAMETER, ElementType.TYPE_USE, ElementType.TYPE, ElementType.METHOD,
        ElementType.FIELD})
public @interface Everywhere {
    String value() default "";
}
