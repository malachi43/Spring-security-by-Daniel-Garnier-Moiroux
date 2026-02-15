package com.malachi.learning_spring_security;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

import java.util.List;

public class RobotAuthenticationProvider implements AuthenticationProvider {
    private final List<String> passwords;

    public RobotAuthenticationProvider(List<String> passwords) {
        this.passwords = passwords;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        RobotAuthentication authRequest = ((RobotAuthentication) authentication);
        String password = authRequest.getPassword();
        boolean isValidPassword = passwords.contains(password);
        if(!isValidPassword){
            throw new BadCredentialsException("You're not a Robot ❌");
        }
        return RobotAuthentication.authenticated();
    }

    @Override
    public boolean supports(Class<?> authentication) {
        System.out.println("This support method is called.");
        return RobotAuthentication.class.isAssignableFrom(authentication);
    }
}
