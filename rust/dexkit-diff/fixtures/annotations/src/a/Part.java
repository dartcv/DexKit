package a;

import java.lang.annotation.*;

@Retention(RetentionPolicy.RUNTIME)
@Target({})
public @interface Part {
    String name() default "";

    int weight() default 1;

    String[] tags() default {};
}
