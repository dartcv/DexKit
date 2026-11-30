package a;

import java.lang.annotation.*;

/** Says nothing about itself but an annotation that only annotation classes have. */
@Retention(RetentionPolicy.RUNTIME)
@Local(id = 9)
public @interface Bare {
}
