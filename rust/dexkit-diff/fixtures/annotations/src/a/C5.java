package a;

@All(flags = {true, false}, bytes = {1, -1}, chars = {'a', '\u4e2d'}, z = true)
@Local(id = 5)
public class C5 implements Comparable<Object> {
    @All(i = 0, l = 0, f = 0f, d = 0, s = 0, c = 0, b = 0, z = false)
    @Deprecated
    protected int count = 5;

    @Everywhere("f5")
    static final String NAME = "name5";

    @All
    @Plain
    private Object other;

    @All(type = String.class, level = Level.HIGH, ints = {1, 2, 3}, text = "")
    public C5() {
    }

    @Deprecated
    @All(b = 7, z = true, text = "alpha beta", part = @Part(name = "p1", weight = 2))
    public int set(@All(flags = {true, false}, bytes = {1, -1}, chars = {'a', '\u4e2d'}, z = true) int value, String name, @Plain("p5") @All(type = String.class, level = Level.HIGH, ints = {1, 2, 3}, text = "") Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 5;
    }

    @Everywhere("m5")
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
        return Integer.compare(count, ((C5) that).count);
    }
}
