FROM postgres:15.20@sha256:dc4093953f104054d485ef4829eb20b7e72d7aec8851de75408333d4002f9dcd AS base
# The upstream entrypoint only needs gosu when started as root.
RUN test "$(id -u postgres)" = 999 && rm /usr/local/bin/gosu
# Preserve merged-usr symlinks and writable directory modes across architectures.
RUN mkdir /layout && cp -a /bin /sbin /lib /tmp /run /docker-entrypoint-initdb.d /layout/ && \
    if [ -L /lib64 ]; then cp -a /lib64 /layout/; fi

# Exclude the deleted helper from all distributed layers.
FROM scratch
COPY --from=base /layout/ /
COPY --from=base /usr/ /usr/
COPY --from=base /etc/ /etc/
COPY --from=base /var/ /var/
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/postgresql/15/bin \
    LANG=en_US.utf8 PG_MAJOR=15 PGDATA=/var/lib/postgresql/data
USER 999:999
VOLUME /var/lib/postgresql/data
EXPOSE 5432
STOPSIGNAL SIGINT
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["postgres"]
