FROM postgres:15.20@sha256:dc4093953f104054d485ef4829eb20b7e72d7aec8851de75408333d4002f9dcd AS base
# The upstream entrypoint only needs gosu when started as root.
RUN test "$(id -u postgres)" = 999 && rm /usr/local/bin/gosu

# Exclude the deleted helper from all distributed layers.
FROM scratch
COPY --from=base / /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/postgresql/15/bin \
    LANG=en_US.utf8 PG_MAJOR=15 PGDATA=/var/lib/postgresql/data
USER 999:999
VOLUME /var/lib/postgresql/data
EXPOSE 5432
STOPSIGNAL SIGINT
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["postgres"]
