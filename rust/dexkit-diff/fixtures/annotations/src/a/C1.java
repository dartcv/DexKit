package a;

@All(s = -3, c = 'x', i = 1 << 20, l = 1L << 40, f = -0.5f, d = 1e100)
@Local(id = 1)
public class C1 implements Comparable<Object> {
    @All(types = {int.class, String[].class, Level.class}, levels = {Level.LOW, Level.MID})
    @Deprecated
    protected int count = 1;

    @Everywhere("f1")
    static final String NAME = "name1";

    @All
    @Plain
    private Object other;

    @All(i = 0, l = 0, f = 0f, d = 0, s = 0, c = 0, b = 0, z = false)
    public C1() {
    }

    @Deprecated
    @All(longs = {1, -1L << 50}, doubles = {0.1, -0.0}, floats = {1f, Float.NaN}, shorts = {300})
    public int set(@All(s = -3, c = 'x', i = 1 << 20, l = 1L << 40, f = -0.5f, d = 1e100) int value, String name, @Plain("p1") @All(i = 0, l = 0, f = 0f, d = 0, s = 0, c = 0, b = 0, z = false) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 1;
    }

    @Everywhere("m1")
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
        return Integer.compare(count, ((C1) that).count);
    }
}
