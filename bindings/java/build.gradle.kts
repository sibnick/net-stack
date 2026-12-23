import org.gradle.api.publish.maven.MavenPublication
import org.gradle.jvm.tasks.Jar

plugins {
    base
}

allprojects {
    group = "com.sibnick.netkraft"
    version = "0.1.0-SNAPSHOT"

    repositories {
        mavenCentral()
    }
}

subprojects {
    apply(plugin = "java-library")
    apply(plugin = "maven-publish")

    extensions.configure<JavaPluginExtension> {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(25))
        }
        withSourcesJar()
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        options.release.set(25)
    }

    extensions.configure<PublishingExtension> {
        publications {
            create<MavenPublication>("mavenJava") {
                from(components["java"])
            }
        }
    }
}

tasks.register<Jar>("bundleJar") {
    group = "build"
    description = "Assembles a combined JAR containing core, netty, and vertx bindings."
    archiveBaseName.set("netkraft-ffm-all")
    destinationDirectory.set(layout.buildDirectory.dir("libs"))
    dependsOn(
        ":netkraft-ffm-core:classes",
        ":netkraft-ffm-netty:classes",
        ":netkraft-ffm-vertx:classes",
    )
    from(project(":netkraft-ffm-core").extensions.getByType<SourceSetContainer>()["main"].output)
    from(project(":netkraft-ffm-netty").extensions.getByType<SourceSetContainer>()["main"].output)
    from(project(":netkraft-ffm-vertx").extensions.getByType<SourceSetContainer>()["main"].output)
}
