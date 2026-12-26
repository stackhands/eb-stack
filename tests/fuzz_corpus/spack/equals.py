from spack.package import *


class Curl(Package):
    """Curl."""

    homepage = "https://curl.se"
    url = "https://curl.se/download/curl-8.5.0.tar.gz"

    version("8.5.0", sha256="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

    depends_on("openssl@==3.0.12", type="run")
    depends_on("zlib@=1.3.1", type="run")
    patch("https://example.invalid/p/fix.patch")
    patch("https://example.invalid/p/..")
    patch("https://example.invalid/p/./")
