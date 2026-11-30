package a;

@All(types = {int.class, String[].class, Level.class}, levels = {Level.LOW, Level.MID})
@Everywhere("k4")
public class C4 implements Comparable<Object> {
    @All(text = "\u4e2d\u6587 alpha", f = Float.POSITIVE_INFINITY, d = Double.NaN, b = -128)
    @Deprecated
    protected int count = 4;

    @Everywhere("f4")
    static final String NAME = "name4";

    @All
    @Plain
    private Object other;

    @All(s = -3, c = 'x', i = 1 << 20, l = 1L << 40, f = -0.5f, d = 1e100)
    public C4() {
    }

    @Deprecated
    @All(part = @Part(tags = "alpha"), type = int[].class, level = Level.MID, c = '\uffff')
    public int set(@All(types = {int.class, String[].class, Level.class}, levels = {Level.LOW, Level.MID}) int value, String name, @Plain("p4") @All(s = -3, c = 'x', i = 1 << 20, l = 1L << 40, f = -0.5f, d = 1e100) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 4;
    }

    @Everywhere("m4")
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
        return Integer.compare(count, ((C4) that).count);
    }
}
