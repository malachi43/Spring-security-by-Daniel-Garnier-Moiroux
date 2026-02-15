package com.malachi.learning_spring_security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSessionEvent;
import org.apache.coyote.BadRequestException;
import org.springframework.http.HttpStatus;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import java.util.Collections;

public class RobotFilter extends OncePerRequestFilter {
    public final String HEADER_NAME = "x-robot-password";
    private final AuthenticationManager authenticationManager;

    public RobotFilter(AuthenticationManager authenticationManager) {
        this.authenticationManager = authenticationManager;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {

         boolean hasXRobotHeader = Collections.list(request.getHeaderNames()).contains(HEADER_NAME);
         if(!hasXRobotHeader){
             doFilter(request,response,filterChain);
             return;
         }

        String password = request.getHeader(HEADER_NAME);
        Authentication authRequest = RobotAuthentication.unauthenticated(password);

         try{
             // 1. Authentication Decision:
             // -> Filter creates the authentication request object
             // -> Filter calls the AuthenticationManager to authenticate the "authentication request object"
             // -> The AuthenticationManager( ProviderManager(concrete class) ) uses an AuthenticationProvider implementation to authenticate the request object
             // -> The AuthenticationProvider returns an "Authentication" object or throws an AuthenticationException if authentication fails
             // -> The Authentication object is saved in the SecurityContextHolder.

             Authentication authentication = authenticationManager.authenticate(authRequest);
             SecurityContext newContext = SecurityContextHolder.createEmptyContext();
             newContext.setAuthentication(authentication);
             SecurityContextHolder.setContext(newContext);
             filterChain.doFilter(request, response); //call the next filter in the chain.
         }catch(BadCredentialsException ex){
             response.setStatus(HttpStatus.FORBIDDEN.value());
             response.setCharacterEncoding("utf-8");
             response.setHeader("Content-Type", "text/plain; charset=utf-8");
             response.getWriter().println(" Oops!!! " + ex.getMessage());
         }


    }
}
