package a;

import java.lang.annotation.*;

/** Without @Target. */
@Retention(RetentionPolicy.RUNTIME)
public @interface Plain {
    String value() default "plain";
}
