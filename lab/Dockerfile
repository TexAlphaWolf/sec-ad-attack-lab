# The lab: a Samba Active Directory domain controller with the attack tools and adhunt, in one container. On start
# it provisions a throwaway domain (lab.local), runs the attacks and benign traffic against it, and writes the run
# (the DC's audit log and the labels) to /out. It touches nothing but this container and the /out volume.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        samba samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind krb5-user ldap-utils \
        python3 python3-pip python3-samba python3-ldb ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --break-system-packages --no-cache-dir ".[attack]"

COPY lab /lab
RUN chmod +x /lab/provision.sh /lab/run_lab.sh
VOLUME ["/out"]
# krb5-user drops a /etc/krb5.conf that the provision step replaces with the domain's own
ENTRYPOINT ["/lab/run_lab.sh"]
