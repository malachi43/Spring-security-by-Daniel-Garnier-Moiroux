package com.malachi.learning_spring_security;

import org.springframework.boot.context.event.ApplicationStartedEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationEventPublisher;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import java.util.List;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            AuthenticationEventPublisher publisher
    ) throws Exception {
        ProviderManager authManager = new ProviderManager(new RobotAuthenticationProvider(List.of("ding-dong","ping-pong","king-kong")));
        authManager.setAuthenticationEventPublisher(publisher);

        return http
                .authorizeRequests(authorizeConfig -> {
                    authorizeConfig.requestMatchers("/").permitAll();
                    authorizeConfig.requestMatchers("/favicon.ico").permitAll();
                    authorizeConfig.requestMatchers("/error").permitAll();
                    authorizeConfig.anyRequest().authenticated();
                })
                .httpBasic(Customizer.withDefaults())
                .formLogin(Customizer.withDefaults())
                .oauth2Login(oauth2Configurer -> {
                    oauth2Configurer.withObjectPostProcessor(
                            //This adds new behaviour to the already created object.
                            new ObjectPostProcessor<AuthenticationProvider>() {
                               @Override
                               public <O extends AuthenticationProvider> O postProcess(O object) {
                                   return (O) new RateLimitAuthenticationProvider(object);
                               }
                    });
                })
                .addFilterBefore(new RobotFilter(authManager), UsernamePasswordAuthenticationFilter.class)
                .authenticationProvider(new DanielAuthenticationProvider()) //include in the provider manager chain
                .build();
    }

    @Bean
    public UserDetailsService userDetailsService(){
        return new InMemoryUserDetailsManager(
                User.builder()
                        .username("Malachi")
                        .password("{noop}strong_secret")
                        .authorities("ROLE_admin")
                        .build()
        );
    }

    @Bean
    public ApplicationListener<ApplicationStartedEvent> successEvent(){
        return event -> {
            System.out.println(String.format("This event: %s of class: %s in triggered", event.getClass().getName(), event.getClass().getName()));
        };
    }
}
