FROM nginx@sha256:0985e772fb9f729e6fa0980da05fca5d9c468e870eed43071545afa9d2e27d94

RUN apk add --no-cache --upgrade \
    "libexpat=2.8.5-r0" \
    "pcre2=10.49-r0"

COPY infrastructure/ingress/nginx.conf /etc/nginx/nginx.conf
COPY infrastructure/ingress/abb-auth/auth.conf /etc/nginx/abb-auth/auth.conf

EXPOSE 8080 8443

STOPSIGNAL SIGQUIT

CMD ["nginx", "-g", "daemon off;"]
