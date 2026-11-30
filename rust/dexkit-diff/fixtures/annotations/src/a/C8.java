package a;

@All(i = 0, l = 0, f = 0f, d = 0, s = 0, c = 0, b = 0, z = false)
@Everywhere("k8")
public class C8 implements Comparable<Object> {
    @All(s = -3, c = 'x', i = 1 << 20, l = 1L << 40, f = -0.5f, d = 1e100)
    @Deprecated
    protected int count = 8;

    @Everywhere("f8")
    static final String NAME = "name8";

    @All
    @Plain
    private Object other;

    @All(flags = {true, false}, bytes = {1, -1}, chars = {'a', '\u4e2d'}, z = true)
    public C8() {
    }

    @Deprecated
    @All(parts = {@Part(name = "p2", tags = {"t1", "t2"}), @Part(name = "p3", weight = 5)})
    public int set(@All(i = 0, l = 0, f = 0f, d = 0, s = 0, c = 0, b = 0, z = false) int value, String name, @Plain("p8") @All(flags = {true, false}, bytes = {1, -1}, chars = {'a', '\u4e2d'}, z = true) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 8;
    }

    @Everywhere("m8")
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
        return Integer.compare(count, ((C8) that).count);
    }
}
