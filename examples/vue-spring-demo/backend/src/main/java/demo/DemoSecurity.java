package demo;

import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

class DemoSecurity {
    @Bean
    SecurityFilterChain demoFilterChain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/demo/articles").permitAll()
            .anyRequest().authenticated())
            .build();
    }
}
