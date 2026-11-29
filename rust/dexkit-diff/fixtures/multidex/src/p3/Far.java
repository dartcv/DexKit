package p3;

import p1.Main;
import p1.User;
import p2.Derived;
import p2.Helper;
import pdup.Dup;

public class Far extends Derived {
    public static void far() {
        Main.target();
        Main.counter = 5;
        Helper.staticCall(7);
        User.foo();
        Helper.sField = 1;
        new Far().baseMethod();
        Dup.dup();
        Dup.dupField = Main.counter;
    }
}
