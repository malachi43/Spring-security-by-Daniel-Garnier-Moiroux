package com.malachi.learning_spring_security;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.AuthorityUtils;

public class DanielAuthenticationProvider implements AuthenticationProvider {
    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        String name = "daniel";
        String username = authentication.getName().toLowerCase();
        if(name.equals(username)){
            return UsernamePasswordAuthenticationToken.authenticated(
                    username,
                    null, //in this case we don't need the password
                    AuthorityUtils.createAuthorityList("Role_admin")
            );
        }
        return null; //another authentication provider should handle this.
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
