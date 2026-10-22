FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    JAVA_TOOL_OPTIONS="-Xmx1024m -Djava.io.tmpdir=/tmp -Duser.home=/tmp" \
    PATH="/opt/jadx/bin:${PATH}"
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
      ca-certificates curl python3 steghide file binutils binwalk foremost \
      pngcheck xxd libimage-exiftool-perl fcrackzip unzip zip \
      ruby ruby-dev build-essential default-jdk-headless \
    && gem install zsteg --version 0.2.14 --no-document \
    && curl --fail --location --retry 3 \
      https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip \
      --output /tmp/jadx.zip \
    && echo "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974  /tmp/jadx.zip" | sha256sum --check \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && chmod +x /opt/jadx/bin/jadx \
    && rm /tmp/jadx.zip \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --user-group --no-create-home analyst
WORKDIR /opt/ctf
COPY scripts/analyze_challenge.py scripts/validate_tools.py ./scripts/
COPY runner/tools.py ./runner/tools.py
USER 10001:10001
ENTRYPOINT ["python3", "/opt/ctf/scripts/analyze_challenge.py"]
