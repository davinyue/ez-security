package org.rdlinux.ezsecurity.shiro.redis.session;

import org.apache.shiro.session.Session;
import org.apache.shiro.session.UnknownSessionException;
import org.apache.shiro.session.mgt.eis.AbstractSessionDAO;
import org.rdlinux.ezsecurity.utils.RedisUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.RedisTemplate;

import java.io.Serializable;
import java.util.Collection;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class ShiroRedisSessionDAO extends AbstractSessionDAO {
    private static final Logger logger = LoggerFactory.getLogger(ShiroRedisSessionDAO.class);
    private String sessionKeyPrefix = "ez-security:session:";
    private final RedisTemplate<Serializable, Object> redisTemplate;

    public ShiroRedisSessionDAO(RedisTemplate<Serializable, Object> redisTemplate, String customSessionKeyPrefix) {
        this.redisTemplate = redisTemplate;
        if (customSessionKeyPrefix != null && !customSessionKeyPrefix.isEmpty()) {
            this.sessionKeyPrefix = this.sessionKeyPrefix + customSessionKeyPrefix + ":";
        }
    }

    @Override
    public void update(Session session) throws UnknownSessionException {
        this.saveSession(session);
    }

    /**
     * save session
     *
     * @param session session
     */
    private void saveSession(Session session) throws UnknownSessionException {
        if (session == null || session.getId() == null) {
            throw new UnknownSessionException("session or session id is null");
        }
        long timeOut = session.getTimeout();
        if (timeOut < 0) {
            this.redisTemplate.opsForValue().set(this.getKey(session.getId()), session);
        } else {
            this.redisTemplate.opsForValue().set(this.getKey(session.getId()), session, timeOut, TimeUnit.MILLISECONDS);
        }
    }

    @Override
    public void delete(Session session) {
        if (session == null || session.getId() == null) {
            ShiroRedisSessionDAO.logger.error("session or session id is null");
            return;
        }
        this.redisTemplate.delete(this.getKey(session.getId()));
    }

    @Override
    public Collection<Session> getActiveSessions() {
        Set<Session> sessions = new HashSet<>();
        Set<Serializable> keys = RedisUtils.scan(this.redisTemplate, this.sessionKeyPrefix + "*");
        if (keys.size() > 0) {
            for (Serializable key : keys) {
                Session s = (Session) this.redisTemplate.opsForValue().get(key);
                sessions.add(s);
            }
        }
        return sessions;
    }

    @Override
    protected Serializable doCreate(Session session) {
        Serializable sessionId = this.generateSessionId(session);
        this.assignSessionId(session, sessionId);
        this.saveSession(session);
        return sessionId;
    }

    @Override
    protected Session doReadSession(Serializable sessionId) {
        if (sessionId == null) {
            return null;
        }
        return (Session) this.redisTemplate.opsForValue().get(this.getKey(sessionId));
    }

    /**
     * 把key加上前缀
     *
     * @param sessionId sessionId
     */
    private String getKey(Serializable sessionId) {
        return this.sessionKeyPrefix + sessionId;
    }
}