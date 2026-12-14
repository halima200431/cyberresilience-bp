FROM nginx:1.30.9-alpine@sha256:f4d899d80aace5e118306956588eb256be0a1bcac97058d98e4788cd1c9082d5
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/proxy-bank.conf /etc/nginx/proxy-bank.conf
COPY nginx/proxy-error.html /usr/share/nginx/html/proxy-error.html
COPY webapp/static /usr/share/nginx/html/static
USER nginx
EXPOSE 8080
ENTRYPOINT ["nginx"]
CMD ["-g","daemon off;"]
HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=4 \
  CMD ["wget","-q","-O","/dev/null","http://127.0.0.1:8080/health"]
