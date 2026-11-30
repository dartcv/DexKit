package a;

import java.lang.annotation.*;

/** One element of every type an annotation can have. */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.FIELD, ElementType.METHOD, ElementType.PARAMETER,
        ElementType.CONSTRUCTOR})
public @interface All {
    byte b() default 1;

    short s() default 2;

    char c() default 'c';

    int i() default 3;

    long l() default 4;

    float f() default 5.5f;

    double d() default 6.25;

    boolean z() default false;

    String text() default "text";

    Class<?> type() default Object.class;

    Level level() default Level.LOW;

    Part part() default @Part;

    Part[] parts() default {};

    int[] ints() default {};

    boolean[] flags() default {};

    byte[] bytes() default {};

    char[] chars() default {};

    long[] longs() default {};

    double[] doubles() default {};

    float[] floats() default {};

    short[] shorts() default {};

    Class<?>[] types() default {};

    Level[] levels() default {};
}
