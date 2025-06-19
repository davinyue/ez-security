package org.rdlinux.ezsecurity.shiro.utils;

import org.bouncycastle.util.encoders.UrlBase64;

import java.nio.charset.StandardCharsets;

public class UrlBase64Utils {
    public static byte[] decode(String data) {
        StringBuilder dataBuilder = new StringBuilder(data);
        while (dataBuilder.length() % 4 != 0) {
            dataBuilder.append('.');
        }
        return UrlBase64.decode(dataBuilder.toString());
    }

    public static String decodeToString(String data) {
        return new String(decode(data), StandardCharsets.UTF_8);
    }

    public static String encode(byte[] data) {
        byte[] encode = UrlBase64.encode(data);
        return new String(encode, StandardCharsets.UTF_8).replace(".", "");
    }

    public static String encode(String data) {
        return encode(data.getBytes(StandardCharsets.UTF_8));
    }
}
