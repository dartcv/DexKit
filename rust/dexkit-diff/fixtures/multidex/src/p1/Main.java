package p1;

import p2.Base;
import p2.Color;
import p2.Derived;
import p2.Helper;
import p2.Iface;
import p2.Tag;
import pdup.Dup;

@Tag(color = Color.RED, type = Helper.class, colors = {Color.BLUE, Color.RED}, name = "main")
public class Main extends Base implements Iface {
    public static int counter;

    @Tag(color = Color.BLUE)
    public Color color = Color.RED;

    public static void target() {
        counter++;
    }

    @Tag(color = Color.GREEN, type = Derived.class)
    public void run(@Tag(colors = {Color.GREEN}) int p) {
        Helper.staticCall(p);
        Helper h = new Helper();
        h.instanceCall();
        Helper.sField = Helper.sField + 1;
        h.iField = h.iField * 2;
        Derived d = new Derived();
        d.baseMethod();
        d.derivedMethod();
        d.baseField = d.derivedField;
        Base.baseStaticMethod();
        super.baseMethod();
        Iface i = this;
        i.ifaceMethod(p);
        String s = Helper.sName + color.name() + Color.RED.ordinal();
        User.foo();
        Dup.dup();
        // Main$1 goes to classes2.dex: its EnclosingMethod value names Main.run in another dex.
        Runnable r = new Runnable() {
            @Override
            public void run() {
                Helper.staticCall(9);
                target();
            }
        };
        r.run();
        p3.Far.far();
        counter += s.length();
    }

    @Override
    public void ifaceMethod(int x) {
        counter += x;
    }

    @Override
    public void baseMethod() {
        baseField--;
    }
}
