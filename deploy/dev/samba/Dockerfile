FROM debian:trixie-slim
RUN apt-get update \
  && apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules openssl \
  && rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf
COPY --chmod=755 entrypoint.sh /entrypoint.sh
EXPOSE 636
ENTRYPOINT ["/entrypoint.sh"]
