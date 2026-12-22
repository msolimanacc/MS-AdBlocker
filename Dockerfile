# Stage 1: Build cross-browser MV3 extension packages (.crx, .xpi, .zip, updates.xml, catalog.json)
FROM python:3.12-slim AS ext-builder

ARG BUILD_OFFLINE=false
WORKDIR /build

RUN pip install --no-cache-dir pillow cryptography

COPY src/ ./src/
COPY scripts/ ./scripts/
COPY filters/ ./filters/

RUN --mount=type=secret,id=crx_key,required=false \
    set -eu; \
    if [ -s /run/secrets/crx_key ]; then \
      KEY_ARG="--key-path /run/secrets/crx_key"; \
    else \
      KEY_ARG="--key-path /tmp/ms-adblocker.pem"; \
    fi; \
    OFFLINE_ARG=""; \
    if [ "$BUILD_OFFLINE" = "true" ]; then OFFLINE_ARG="--offline"; fi; \
    python3 scripts/build.py $OFFLINE_ARG $KEY_ARG --export-web /out/dl --export-images /out/images; \
    rm -f /tmp/ms-adblocker.pem

# Stage 2: Build & publish ASP.NET Core 10 MVC download portal
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS dotnet-builder

WORKDIR /src
COPY web/MSAdBlocker.Web/MSAdBlocker.Web.csproj ./web/MSAdBlocker.Web/
RUN dotnet restore web/MSAdBlocker.Web/MSAdBlocker.Web.csproj

COPY web/MSAdBlocker.Web/ ./web/MSAdBlocker.Web/
RUN dotnet publish web/MSAdBlocker.Web/MSAdBlocker.Web.csproj -c Release -o /app/publish /p:UseAppHost=false

# Stage 3: Minimal runtime image
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final

WORKDIR /app
ENV ASPNETCORE_URLS=http://+:8080 \
    ASPNETCORE_ENVIRONMENT=Production
EXPOSE 8080

COPY --from=dotnet-builder /app/publish ./
COPY --from=ext-builder /out/dl ./wwwroot/dl
COPY --from=ext-builder /out/images ./wwwroot/images

RUN chown -R $APP_UID:$APP_UID /app/wwwroot/dl /app/wwwroot/images

USER $APP_UID
ENTRYPOINT ["dotnet", "MSAdBlocker.Web.dll"]
