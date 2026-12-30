from spack.package import *


class Curl(Package):
    """Curl."""

    homepage = "https://curl.se"
    url = "https://curl.se/download/curl-8.5.0.tar.gz"

    version("8.5.0", sha256="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

    depends_on("zlib@==*", type="run")
    depends_on("openssl@==*.*", type="run")
    depends_on("nghttp2@==1.64.0", type="run")
