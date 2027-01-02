dependencies {
    api(project(":netkraft-ffm-netty"))
    compileOnly("io.vertx:vertx-core:5.2.3")
    compileOnly("io.vertx:vertx-launcher-application:5.2.3")
    testImplementation("io.netty:netty-transport:4.2.20.Final")
    testImplementation("io.vertx:vertx-core:5.2.3")
}

tasks.named<Test>("test") {
    failOnNoDiscoveredTests = false
}

tasks.register<JavaExec>("testUdp") {
    group = "verification"
    description = "Runs FFM v7/v8, Netty 4.2, and Vert.x 5 UDP integration checks against libnetkraft.so."
    dependsOn("testClasses")
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("com.sibnick.netkraft.ffm.vertx.NetKraftUdpIntegrationTest")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    val libPath = rootProject.projectDir.resolve("../../build/libnetkraft.so").normalize().absolutePath
    systemProperty("netkraft.lib.path", libPath)
    environment("NETKRAFT_BACKEND", "loopback")
    environment("NETKRAFT_IP6", "fd00::5")
}
