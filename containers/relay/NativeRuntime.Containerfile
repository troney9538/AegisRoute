# Build from the locally verified deployed image; no package downloads or keys.
FROM localhost/aegis-relay:0.2.1-dualstack
USER root
RUN groupadd --gid 985 aegis-relay && useradd --uid 986 --gid 985 --no-create-home --home-dir /var/lib/aegis-relay --shell /sbin/nologin aegis-relay
COPY aegis-relay /usr/local/bin/aegis-relay
COPY aegis-native-relay-runtime-check /usr/local/libexec/aegisroute/aegis-native-relay-runtime-check
COPY aegis-native-network-probe /usr/local/libexec/aegisroute/aegis-native-network-probe
COPY check-native-runtime.sh /usr/local/libexec/aegisroute/check-native-runtime.sh
USER 986:985
ENTRYPOINT ["/usr/local/bin/aegis-relay"]
CMD ["7000"]
