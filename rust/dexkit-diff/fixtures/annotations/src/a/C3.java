package a;

@All(parts = {@Part(name = "p2", tags = {"t1", "t2"}), @Part(name = "p3", weight = 5)})
@Plain("c3")
public class C3 extends C2 implements Comparable<Object> {
    @All(longs = {1, -1L << 50}, doubles = {0.1, -0.0}, floats = {1f, Float.NaN}, shorts = {300})
    @Deprecated
    protected int count = 3;

    @Everywhere("f3")
    static final String NAME = "name3";

    @All
    @Plain
    private Object other;

    @All(b = 7, z = true, text = "alpha beta", part = @Part(name = "p1", weight = 2))
    public C3() {
    }

    @Deprecated
    @All(i = 0, l = 0, f = 0f, d = 0, s = 0, c = 0, b = 0, z = false)
    public int set(@All(parts = {@Part(name = "p2", tags = {"t1", "t2"}), @Part(name = "p3", weight = 5)}) int value, String name, @Plain("p3") @All(b = 7, z = true, text = "alpha beta", part = @Part(name = "p1", weight = 2)) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 3;
    }

    @Everywhere("m3")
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
        return Integer.compare(count, ((C3) that).count);
    }
}
