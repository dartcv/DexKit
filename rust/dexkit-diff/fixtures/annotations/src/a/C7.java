package a;

@All(text = "\u4e2d\u6587 alpha", f = Float.POSITIVE_INFINITY, d = Double.NaN, b = -128)
public class C7 implements Comparable<Object> {
    @All(b = 7, z = true, text = "alpha beta", part = @Part(name = "p1", weight = 2))
    @Deprecated
    protected int count = 7;

    @Everywhere("f7")
    static final String NAME = "name7";

    @All
    @Plain
    private Object other;

    @All(types = {int.class, String[].class, Level.class}, levels = {Level.LOW, Level.MID})
    public C7() {
    }

    @Deprecated
    @All(type = String.class, level = Level.HIGH, ints = {1, 2, 3}, text = "")
    public int set(@All(text = "\u4e2d\u6587 alpha", f = Float.POSITIVE_INFINITY, d = Double.NaN, b = -128) int value, String name, @Plain("p7") @All(types = {int.class, String[].class, Level.class}, levels = {Level.LOW, Level.MID}) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 7;
    }

    @Everywhere("m7")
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
        return Integer.compare(count, ((C7) that).count);
    }
}
