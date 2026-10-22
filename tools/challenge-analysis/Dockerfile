FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    JAVA_TOOL_OPTIONS="-Xmx1024m -Djava.io.tmpdir=/tmp -Duser.home=/tmp" \
    PATH="/opt/jadx/bin:${PATH}"
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
      ca-certificates curl python3 gnupg steghide file binutils binwalk foremost \
      pngcheck xxd libimage-exiftool-perl fcrackzip unzip zip \
      ruby ruby-dev build-essential default-jdk-headless \
    && gem install zsteg --version 0.2.14 --no-document \
    && curl --fail --location --retry 3 \
      https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip \
      --output /tmp/jadx.zip \
    && echo "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974  /tmp/jadx.zip" | sha256sum --check \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && chmod +x /opt/jadx/bin/jadx \
    && mkdir /opt/dictionaries \
    && curl --fail --location --retry 3 \
      https://raw.githubusercontent.com/danielmiessler/SecLists/913b327317496d062bcc7cace524aaad8a693be2/Passwords/Common-Credentials/10k-most-common.txt \
      --output /opt/dictionaries/common-10k.txt \
    && echo "68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce  /opt/dictionaries/common-10k.txt" | sha256sum --check \
    && rm /tmp/jadx.zip \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --user-group --no-create-home analyst
WORKDIR /opt/ctf
COPY scripts/analyze_challenge.py scripts/validate_tools.py scripts/gpg_profile.py ./scripts/
COPY runner/tools.py ./runner/tools.py
USER 10001:10001
ENTRYPOINT ["python3", "/opt/ctf/scripts/analyze_challenge.py"]
