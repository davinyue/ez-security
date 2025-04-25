package org.rdlinux.ezsecurity.shiro.security.session;

import org.apache.shiro.session.Session;
import org.rdlinux.ezsecurity.shiro.redis.session.ShiroRedisSessionDAO;
import org.springframework.data.redis.core.RedisTemplate;

import java.io.Serializable;

public class SecurityShiroRedisSessionDAO extends ShiroRedisSessionDAO {
    private final SessionKeyStore sessionKeyStore;

    public SecurityShiroRedisSessionDAO(RedisTemplate<Serializable, Object> redisTemplate,
                                        SessionKeyStore sessionKeyStore, String customSessionKeyPrefix) {
        super(redisTemplate, customSessionKeyPrefix);
        this.sessionKeyStore = sessionKeyStore;
    }

    @Override
    public void delete(Session session) {
        super.delete(session);
        this.sessionKeyStore.deleteMapBySessionId(session.getId().toString());
    }
}
