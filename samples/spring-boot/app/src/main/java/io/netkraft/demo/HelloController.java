package io.netkraft.demo;

import java.time.Instant;
import java.util.Map;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Two endpoints: an HTML landing page and a JSON status route. Both
 * prove the full path host -> QEMU -> virtio-net -> NetKraft TCP ->
 * JVM sockets -> Spring MVC -> back out again.
 */
@RestController
public class HelloController {

    @GetMapping(value = "/", produces = MediaType.TEXT_HTML_VALUE)
    public String index() {
        return """
                <!DOCTYPE html>
                <html>
                  <head><title>Spring Boot on NetKraft</title></head>
                  <body>
                    <h1>Spring Boot on NetKraft</h1>
                    <p>You reached a Spring Boot 4 application running in a
                       HotSpot JVM inside a Unikraft unikernel. Every byte of
                       this response crossed the NetKraft D network stack.</p>
                    <p>Try <a href="/api/status">/api/status</a>.</p>
                  </body>
                </html>
                """;
    }

    @GetMapping("/api/status")
    public Map<String, Object> status() {
        return Map.of(
                "app", "netkraft-demo",
                "jvm", System.getProperty("java.version"),
                "runtime", System.getProperty("java.vm.name"),
                "time", Instant.now().toString());
    }
}