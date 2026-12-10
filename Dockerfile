FROM php:8.3-apache

RUN a2enmod rewrite headers

RUN printf "upload_max_filesize=100M\npost_max_size=110M\nmax_execution_time=300\n" \
    > /usr/local/etc/php/conf.d/uploads.ini

COPY . /var/www/html/

RUN mkdir -p /var/www/html/storage \
    && chown -R www-data:www-data /var/www/html \
    && chmod 775 /var/www/html/storage

EXPOSE 80