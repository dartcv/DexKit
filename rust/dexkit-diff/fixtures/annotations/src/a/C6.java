package a;

@All(longs = {1, -1L << 50}, doubles = {0.1, -0.0}, floats = {1f, Float.NaN}, shorts = {300})
@Plain("c6")
@Everywhere("k6")
public class C6 extends C5 implements Comparable<Object> {
    @All(part = @Part(tags = "alpha"), type = int[].class, level = Level.MID, c = '\uffff')
    @Deprecated
    protected int count = 6;

    @Everywhere("f6")
    static final String NAME = "name6";

    @All
    @Plain
    private Object other;

    @All(parts = {@Part(name = "p2", tags = {"t1", "t2"}), @Part(name = "p3", weight = 5)})
    public C6() {
    }

    @Deprecated
    @All(s = -3, c = 'x', i = 1 << 20, l = 1L << 40, f = -0.5f, d = 1e100)
    public int set(@All(longs = {1, -1L << 50}, doubles = {0.1, -0.0}, floats = {1f, Float.NaN}, shorts = {300}) int value, String name, @Plain("p6") @All(parts = {@Part(name = "p2", tags = {"t1", "t2"}), @Part(name = "p3", weight = 5)}) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 6;
    }

    @Everywhere("m6")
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
        return Integer.compare(count, ((C6) that).count);
    }
}
