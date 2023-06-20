package org.rdlinux.ezsecurity.utils;

import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ScanOptions;

import java.io.Serializable;
import java.util.HashSet;
import java.util.Set;

public class RedisUtils {
    public static Set<Serializable> scan(RedisTemplate<Serializable, Object> redisTemplate, String match) {
        Set<Serializable> keys = redisTemplate.execute((RedisCallback<Set<Serializable>>) connection -> {
            Set<Serializable> keysTmp = new HashSet<>();
            Cursor<byte[]> cursor = connection.scan(ScanOptions.scanOptions()
                    .match(match).count(100).build());
            while (cursor.hasNext()) {
                keysTmp.add(new String(cursor.next()));
            }
            return keysTmp;
        });
        if (keys == null) {
            keys = new HashSet<>();
        }
        return keys;
    }
}
