#!/bin/sh
# Build the Spring Boot demo jar with the host JDK (Java 25).
#
# Uses $MVN if set, then a system mvn, then the cached maven wrapper
# distribution under ~/.m2/wrapper. Override JAVA_HOME to pick the
# build JDK (default: the host OpenJDK 25 install).
set -eu

SAMPLE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
APP_DIR="$SAMPLE_DIR/app"

export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"

if [ -n "${MVN:-}" ]; then
	mvn_bin="$MVN"
elif command -v mvn >/dev/null 2>&1; then
	mvn_bin=mvn
else
	mvn_bin=$(find "$HOME/.m2/wrapper/dists" -type f -name mvn -path '*/bin/mvn' \
		| sort | tail -n 1)
fi
[ -n "${mvn_bin:-}" ] || { echo "No maven found. Set MVN=/path/to/mvn." >&2; exit 1; }

"$mvn_bin" -B -ntp -f "$APP_DIR/pom.xml" package -DskipTests
echo "netkraft-spring: demo jar at $APP_DIR/target/netkraft-demo.jar"