package org.luckypray.dexkit.ormfixture;

import java.util.Map;

// Target types for the ORM tests: D8 compiles these class files into the fixture dex,
// and the JVM tests load the same classes by reflection.
public final class Chat {
    private Chat() {}
    static void mark(String tag) {}

    public static final class Content {
        public String text;
        private int state;
        public Content(String text) { this.text = text; }
        void markRead() { state = 1; }
        public int state() { return state; }
    }
    public interface Listener {
        void sent(Content content);
        void failed(Content content, int code);
    }
    public static final class EchoListener implements Listener {
        public void sent(Content content) {}
        public void failed(Content content, int code) {}
    }
    public static class Base {
        public String describe() { mark("orm_fixture_base"); return "base"; }
    }
    public static final class Sender extends Base {
        private final Map<String, Object> extras;
        private Content content;
        public Sender(Map<String, Object> extras) { this.extras = extras; }
        public static Sender create(Map<String, Object> extras) { return new Sender(extras); }
        public Sender content(Content content) { content.markRead(); this.content = content; return this; }
        public Sender user(String uid) { extras.put("uid", uid); return this; }
        public void send(Listener listener) { mark("orm_fixture_send"); listener.sent(content); }
        public void attach(String[] paths) { extras.put("paths", paths); }
        public void reset() { content = null; }
        public void clear() { extras.clear(); }
    }
    public static final class Twins {
        public void left() { mark("orm_fixture_twins"); }
        public void right() { mark("orm_fixture_twins"); }
    }
}
