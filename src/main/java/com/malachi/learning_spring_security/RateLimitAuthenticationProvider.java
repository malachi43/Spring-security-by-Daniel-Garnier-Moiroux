package com.malachi.learning_spring_security;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class RateLimitAuthenticationProvider implements AuthenticationProvider {
    private final AuthenticationProvider delegate;
    private Map<String, Instant> cache = new ConcurrentHashMap<String, Instant>();

    public RateLimitAuthenticationProvider(AuthenticationProvider delegate) {
        this.delegate = delegate;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        Authentication parentAuth =  delegate.authenticate(authentication);
        if(parentAuth == null) {
            return null;
        }
        if(update(parentAuth)){
            return parentAuth;
        }
        throw new BadCredentialsException("NOT SO FAST!!!");
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }


    private boolean update(Authentication parentAuth){
        Instant now = Instant.now();
        Instant previousAuthTime = cache.get(parentAuth.getName());
        cache.put(parentAuth.getName(), now);
        return previousAuthTime == null || previousAuthTime.plus(Duration.ofMinutes(1)).isBefore(now);
    }

}
