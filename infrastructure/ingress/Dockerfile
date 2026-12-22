# Pinned official library/nginx:stable-alpine (1.30.9, published 2026-12-21; remediates 5 CRITICAL and 4 HIGH nginx 1.30.5 advisories)
FROM nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce

RUN apk upgrade --no-cache

COPY infrastructure/ingress/nginx.conf /etc/nginx/nginx.conf
COPY infrastructure/ingress/abb-auth/auth.conf /etc/nginx/abb-auth/auth.conf

EXPOSE 8080 8443

STOPSIGNAL SIGQUIT

CMD ["nginx", "-g", "daemon off;"]
