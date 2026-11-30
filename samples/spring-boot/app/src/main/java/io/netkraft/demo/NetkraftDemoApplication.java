package io.netkraft.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Demo application for the Spring Boot on NetKraft sample.
 *
 * The app is plain Spring Boot: nothing here knows about Unikraft.
 * The guest runs it with a normal HotSpot JVM through the Unikraft
 * Linux binary-compatibility layer, and NetKraft answers every socket
 * call the JVM makes.
 */
@SpringBootApplication
public class NetkraftDemoApplication {

    public static void main(String[] args) {
        SpringApplication.run(NetkraftDemoApplication.class, args);
    }
}