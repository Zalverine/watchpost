FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/Watchpost/Watchpost.csproj .
RUN dotnet restore
COPY src/Watchpost .
RUN dotnet publish -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
RUN mkdir data && chown $APP_UID data
USER $APP_UID
ENV Urls=http://0.0.0.0:5080
ENTRYPOINT ["dotnet", "Watchpost.dll"]
