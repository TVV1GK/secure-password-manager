FROM maven:3.9.16-eclipse-temurin-25-alpine AS build
WORKDIR /app

COPY pom.xml .
RUN mvn -B -q dependency:go-offline

COPY src ./src

RUN mvn -B -q package -DskipTests \
    && cp target/*.jar /app/app.jar

FROM eclipse-temurin:25-jre-alpine
WORKDIR /app

RUN addgroup -S spm && adduser -S -G spm -H spm
COPY --from=build --chown=spm:spm /app/app.jar /app/app.jar
USER spm

ENV SPRING_PROFILES_ACTIVE=prod \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError -Djava.security.egd=file:/dev/urandom"

EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
