package com.malachi.learning_spring_security;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Optional;

@RestController
public class WebController {

    @GetMapping("/")
    public String publicPage(){
        return "Hello Malachi";
    }

    @GetMapping("/private")
    public String privatePage() throws InterruptedException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        System.out.println("In MAIN THREAD -> " + authentication.toString());
        Thread t = new Thread(() -> {
            System.out.println("In NEW THREAD -> " + SecurityContextHolder.getContext().getAuthentication());
        });
        t.start();
        t.join(); //we wait for this to finish before processing the next line.

        return "This should be private 🔐, Welcome!!! " + getName(authentication);
    }

    private String getName(Authentication authentication) {
        return Optional.of(authentication.getPrincipal())
                .filter(OidcUser.class::isInstance)
                .map(OidcUser.class::cast)
                .map(OidcUser::getEmail)
                .orElseGet(authentication::getName);
    }
}
