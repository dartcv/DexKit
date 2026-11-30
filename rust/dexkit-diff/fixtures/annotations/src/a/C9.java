package a;

@All(part = @Part(tags = "alpha"), type = int[].class, level = Level.MID, c = '\uffff')
@Plain("c9")
@Local(id = 9)
public class C9 extends C8 implements Comparable<Object> {
    @All(type = String.class, level = Level.HIGH, ints = {1, 2, 3}, text = "")
    @Deprecated
    protected int count = 9;

    @Everywhere("f9")
    static final String NAME = "name9";

    @All
    @Plain
    private Object other;

    @All(longs = {1, -1L << 50}, doubles = {0.1, -0.0}, floats = {1f, Float.NaN}, shorts = {300})
    public C9() {
    }

    @Deprecated
    @All(types = {int.class, String[].class, Level.class}, levels = {Level.LOW, Level.MID})
    public int set(@All(part = @Part(tags = "alpha"), type = int[].class, level = Level.MID, c = '\uffff') int value, String name, @Plain("p9") @All(longs = {1, -1L << 50}, doubles = {0.1, -0.0}, floats = {1f, Float.NaN}, shorts = {300}) Object extra) {
        count = value;
        other = extra;
        return count + name.length() + 9;
    }

    @Everywhere("m9")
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
        return Integer.compare(count, ((C9) that).count);
    }
}
