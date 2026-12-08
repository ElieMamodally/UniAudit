# Serveur Linux mal configuré : root SSH autorisé, mot de passe accepté, compte sans mot de passe,
# pas de pare-feu, base de données exposée, pas de journalisation ni sauvegarde.
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server sudo procps iproute2 python3 \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /srv/www
RUN useradd -m -s /bin/bash audit && echo 'audit:AuditLab-2026' | chpasswd \
    && useradd -m -s /bin/bash guest && passwd -d guest \
    && useradd -m -s /bin/bash bob && usermod -aG sudo bob \
    && echo 'root:root' | chpasswd && chmod 644 /etc/shadow \
    && printf 'PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n' >> /etc/ssh/sshd_config
EXPOSE 22 80 3306
CMD ["sh", "-c", "python3 -m http.server 80 --directory /srv/www & python3 -m http.server 3306 --bind 0.0.0.0 --directory /tmp & exec /usr/sbin/sshd -D -e"]
