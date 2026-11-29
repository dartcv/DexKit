package p1;

public class User {
    public String name;

    public static void foo() {
        new User().name = "u";
        Main.counter--;
        Main.target();
    }
}
