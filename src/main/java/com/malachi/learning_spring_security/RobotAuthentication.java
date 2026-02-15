package com.malachi.learning_spring_security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

public class RobotAuthentication implements Authentication {
    private final boolean isAuthenticated;
    private final List<GrantedAuthority> authorities;
    private final String password;

    public RobotAuthentication(List<GrantedAuthority> authorities, String password) {
        this.password = password;
        this.authorities = authorities;
        this.isAuthenticated = password == null;
    }

   //The authentication request yet to be authenticated.
    public static RobotAuthentication unauthenticated(String password){
        return new RobotAuthentication(Collections.emptyList(), password);
    }

    //The Authenticated object after successful authentication.
    public static RobotAuthentication authenticated(){
        return new RobotAuthentication(AuthorityUtils.createAuthorityList("ROLE_robot"), null);
    }

    @Override
    public String getName() {
        return "IRobot🤖";
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public Object getDetails() {
        return null;
    }

    @Override
    public Object getPrincipal() {
        return getName();
    }

    //This is always true since the user in already authenticated
    @Override
    public boolean isAuthenticated() {
        return isAuthenticated;
    }

    //This should throw an error since we want immutability. The object should be immutable. New object can be created but existing object cannot be changed.
    @Override
    public void setAuthenticated(boolean isAuthenticated) throws IllegalArgumentException {
        throw new IllegalArgumentException("cannot set isAuthenticated flag");
    }

    public String getPassword(){
        return password;
    }


}
