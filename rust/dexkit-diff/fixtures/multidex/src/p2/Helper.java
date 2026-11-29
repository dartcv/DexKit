package p2;

public class Helper {
    public static int sField;
    public static String sName = "helper";
    public long iField;

    public static int staticCall(int a) {
        return a + sField;
    }

    public int instanceCall() {
        return (int) iField;
    }

    public static void localUse() {
        sField = staticCall(1);
        new Helper().iField = 2;
    }
}
