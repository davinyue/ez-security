package org.rdlinux.ezsecurity.utils;

public class Assert {
    public static void notNull(Object object, String msg) {
        if (object == null) {
            throw new IllegalArgumentException(msg);
        }
    }

    public static void notEmpty(String object, String msg) {
        if (object == null || object.isEmpty()) {
            throw new IllegalArgumentException(msg);
        }
    }
}
