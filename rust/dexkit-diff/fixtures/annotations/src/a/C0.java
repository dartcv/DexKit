package a;

@All(b = 7, z = true, text = "alpha beta", part = @Part(name = "p1", weight = 2))
@Plain("c0")
@Everywhere("k0")
public class C0 implements Comparable<Object> {
    @All(parts = {@Part(name = "p2", tags = {"t1", "t2"}), @Part(name = "p3", weight = 5)})
    @Deprecated
    protected int count = 0;

    @Everywhere("f0")
    static final String NAME = "name0";

    @All
    @Plain
    private Object other;

    @All(text = "\u4e2d\u6587 alpha", f = Float.POSITIVE_INFINITY, d = Double.NaN, b = -128)
    public C0() {
    }

    @Deprecated
    @All(flags = {true, false}, bytes = {1, -1}, chars = {'a', '\u4e2d'}, z = true)
    public int set(@All(b = 7, z = true, text = "alpha beta", part = @Part(name = "p1", weight = 2)) int value, String name, @Plain("p0") @All(text = "\u4e2d\u6587 alpha", f = Float.POSITIVE_INFINITY, d = Double.NaN, b = -128) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 0;
    }

    @Everywhere("m0")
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
        return Integer.compare(count, ((C0) that).count);
    }
}
