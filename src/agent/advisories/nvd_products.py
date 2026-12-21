"""The reviewed table that maps packages of other repositories to NVD's products (#108).

Only what is listed here is matched against NVD; everything else stays "Not checked" (CHK-07).
Rows are reviewed in pull requests, so the same packages always match the same products
(AGT-03). Each row names the package that holds the program, not its libraries or plugins, so
one program gives one finding for each CVE.

Origins are the repositories' own names: for dpkg the Origin of their Release file, for rpm the
Vendor of their packages, as read on 2026-12-21.
"""

from agent.advisories.nvd_product import NvdProduct
from agent.packages import OutsidePackage

_NGINX = (("f5", "nginx"), ("f5", "nginx_open_source"), ("nginx", "nginx"))
_POSTGRESQL = (("postgresql", "postgresql"),)
_MARIADB = (("mariadb", "mariadb"),)
_MYSQL = (("oracle", "mysql"), ("oracle", "mysql_server"), ("mysql", "mysql"))
_REDIS = (("redis", "redis"), ("redislabs", "redis"))
# NVD names Docker Engine both ways, depending on who wrote the record.
_DOCKER = (("docker", "docker"), ("mobyproject", "moby"))
_CONTAINERD = (("linuxfoundation", "containerd"),)

PRODUCTS = (
    # nginx.org
    NvdProduct("dpkg", r"nginx", frozenset({"nginx"}), _NGINX),
    NvdProduct("rpm", r"nginx", frozenset({"NGINX Packaging <nginx-packaging@f5.com>"}), _NGINX),
    # PGDG: one package for each major version, such as postgresql-16 or postgresql16-server.
    NvdProduct("dpkg", r"postgresql-\d+", frozenset({"apt.postgresql.org"}), _POSTGRESQL),
    NvdProduct(
        "rpm",
        r"postgresql\d+-server",
        frozenset({"PostgreSQL Global Development Group"}),
        _POSTGRESQL,
    ),
    # MariaDB's own repositories
    NvdProduct("dpkg", r"mariadb-server", frozenset({"MariaDB"}), _MARIADB),
    NvdProduct("rpm", r"MariaDB-server", frozenset({"MariaDB Foundation"}), _MARIADB),
    # Oracle's MySQL repositories
    NvdProduct("dpkg", r"mysql-community-server", frozenset({"MySQL"}), _MYSQL),
    NvdProduct(
        "rpm", r"mysql-community-server", frozenset({"Oracle and/or its affiliates"}), _MYSQL
    ),
    # packages.redis.io. Its rpm repository could not be confirmed, so rpm is not listed.
    NvdProduct("dpkg", r"redis-server", frozenset({"packages.redis.io"}), _REDIS),
    # download.docker.com. Its containerd.io rpm has no Vendor tag: the name is Docker's own.
    NvdProduct("dpkg", r"docker-ce", frozenset({"Docker"}), _DOCKER),
    NvdProduct("rpm", r"docker-ce", frozenset({"Docker"}), _DOCKER),
    NvdProduct("dpkg", r"containerd\.io", frozenset({"Docker"}), _CONTAINERD),
    NvdProduct("rpm", r"containerd\.io", frozenset({"no vendor"}), _CONTAINERD),
)


def nvd_product(package: OutsidePackage) -> NvdProduct | None:
    """The table's row for a package, or None if it is not matched against NVD."""
    return next((product for product in PRODUCTS if product.matches(package)), None)
