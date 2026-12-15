FROM openjdk:17-jdk-slim
WORKDIR /app
COPY target/product-service.jar app.jar
# Security Misconfiguration: Ejecución como root sin directiva USER non-root
ENV DB_PASSWORD=admin_super_secret_db_2026
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "app.jar"]
