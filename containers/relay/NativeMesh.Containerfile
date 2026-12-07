FROM localhost/aegis-relay:native-runtime-v1
USER root
RUN groupadd --gid 986 aegis-router && useradd --uid 987 --gid 986 --no-create-home --home-dir /var/lib/aegis-router --shell /sbin/nologin aegis-router
COPY aegis-relay /usr/local/bin/aegis-relay
COPY aegis-native-stream-router /usr/local/libexec/aegisroute/aegis-native-stream-router
COPY aegis-native-path-probe /usr/local/libexec/aegisroute/aegis-native-path-probe
USER 986:985
ENV AEGIS_NATIVE_ROUTING=1
ENTRYPOINT ["/usr/local/bin/aegis-relay"]
CMD ["7000"]
