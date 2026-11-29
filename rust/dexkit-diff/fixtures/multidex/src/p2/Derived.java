package p2;

public class Derived extends Base {
    public int derivedField;

    public void derivedMethod() {
        derivedField = baseField;
    }
}
