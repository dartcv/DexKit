package p2;

import p1.Main;
import p1.User;
import pdup.Dup;

public class Caller {
    @Tag(color = Color.BLUE, type = Main.class)
    public static void call() {
        Main.target();
        Main.counter++;
        new User().name = "x";
        User.foo();
        Helper.staticCall(3);
        Dup.dup();
        p3.Far.far();
    }
}
