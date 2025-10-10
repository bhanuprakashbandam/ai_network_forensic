# syntax=docker/dockerfile:1
FROM maven:3.9.6-eclipse-temurin-21 AS build
WORKDIR /src
COPY . .
RUN mvn -DskipTests clean package

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /src/target/ai-network-forensic-0.0.1-SNAPSHOT.jar app.jar
ENV JAVA_TOOL_OPTIONS=-Xms256m -Xmx1024m
EXPOSE 8080
ENTRYPOINT ["java","-jar","/app/app.jar"]
