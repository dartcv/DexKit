package a;

@All(type = String.class, level = Level.HIGH, ints = {1, 2, 3}, text = "")
@Everywhere("k2")
public class C2 implements Comparable<Object> {
    @All(flags = {true, false}, bytes = {1, -1}, chars = {'a', '\u4e2d'}, z = true)
    @Deprecated
    protected int count = 2;

    @Everywhere("f2")
    static final String NAME = "name2";

    @All
    @Plain
    private Object other;

    @All(part = @Part(tags = "alpha"), type = int[].class, level = Level.MID, c = '\uffff')
    public C2() {
    }

    @Deprecated
    @All(text = "\u4e2d\u6587 alpha", f = Float.POSITIVE_INFINITY, d = Double.NaN, b = -128)
    public int set(@All(type = String.class, level = Level.HIGH, ints = {1, 2, 3}, text = "") int value, String name, @Plain("p2") @All(part = @Part(tags = "alpha"), type = int[].class, level = Level.MID, c = '\uffff') Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 2;
    }

    @Everywhere("m2")
    public Object get(@Plain Object fallback) {
        Runnable task = new Runnable() {
            @Override
            public void run() {
                count++;
            }
        };
        task.run();
        return other == null ? fallback : other;
    }

    @Override
    public int compareTo(Object that) {
        return Integer.compare(count, ((C2) that).count);
    }
}
