"""Which packages are kernels, server programs or shared libraries, by name (#59).

A fixed table to start with (#34): a package that is not in it gets Restart.UNKNOWN. Finding the
processes that loaded a library would need new facts read from /proc, which is not done yet.
"""

from fnmatch import fnmatchcase

# Binary and source names, since findings may carry either. The same kernels the package
# collectors keep only the running one of (VUL-02).
KERNELS = (
    # Debian and Ubuntu sources. Signed kernels are named after these too.
    "linux",
    "linux-image-*",
    "linux-signed*",
    "linux-aws*",
    "linux-azure*",
    "linux-gcp*",
    "linux-hwe*",
    "linux-oem*",
    "linux-lowlatency*",
    "linux-raspi*",
    "linux-oracle*",
    "linux-ibm*",
    "linux-gke*",
    "linux-nvidia*",
    "linux-kvm*",
    "linux-vmware*",
    "linux-realtime*",
    # Such as linux-6.1, the newer kernel of Debian 11.
    "linux-[0-9]*",
    # Red Hat binaries, such as kernel-core and kernel-modules, and SUSE sources, such as
    # kernel-default and kernel-rt. Firmware and live patches are not kernels.
    "kernel",
    "kernel-*",
    # Alpine flavors.
    "linux-lts",
    "linux-virt",
    "linux-edge",
    "linux-stable",
    "linux-rpi*",
)
NOT_KERNELS = ("kernel-firmware*", "kernel-livepatch*")

SERVICES: dict[str, tuple[str, ...]] = {
    "openssh": ("ssh", "sshd"),
    "openssh-server": ("ssh", "sshd"),
    "nginx": ("nginx",),
    "nginx-core": ("nginx",),
    "apache2": ("apache2",),
    "httpd": ("httpd",),
    "haproxy": ("haproxy",),
    "postgresql": ("postgresql",),
    "postgresql-*": ("postgresql",),
    "mysql-server": ("mysql",),
    "mysql-server-*": ("mysql",),
    "mariadb": ("mariadb",),
    "mariadb-server": ("mariadb",),
    "redis": ("redis", "redis-server"),
    "redis-server": ("redis-server",),
    "docker.io": ("docker",),
    "docker-ce": ("docker",),
    "containerd": ("containerd",),
    "containerd.io": ("containerd",),
    "bind9": ("named",),
    "bind": ("named",),
    "postfix": ("postfix",),
    "exim4": ("exim4",),
    "cron": ("cron",),
    "cronie": ("crond",),
    "rsyslog": ("rsyslog",),
    "chrony": ("chrony", "chronyd"),
}

LIBRARIES = (
    "openssl",
    "libssl*",
    "glibc",
    "libc6",
    "musl",
    "zlib",
    "zlib1g",
    "gnutls*",
    "libgnutls*",
    "krb5",
    "libkrb5*",
    "libxml2",
    "curl",
    "libcurl*",
    "expat",
    "libexpat*",
    "sqlite3",
    "libsqlite3*",
    "pcre2",
    "libpcre2*",
)


def is_kernel(package: str) -> bool:
    if any(fnmatchcase(package, p) for p in NOT_KERNELS):
        return False
    return any(fnmatchcase(package, p) for p in KERNELS)


def is_library(package: str) -> bool:
    return any(fnmatchcase(package, p) for p in LIBRARIES)


def services_of(package: str) -> tuple[str, ...]:
    """The services of a server program, or none if the table does not know it."""
    for pattern, services in SERVICES.items():
        if fnmatchcase(package, pattern):
            return services
    return ()
