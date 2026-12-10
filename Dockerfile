FROM php:8.3-apache

# Включаем mod_rewrite
RUN a2enmod rewrite

# Лимиты загрузки
RUN echo "upload_max_filesize=100M\npost_max_size=110M\nmax_execution_time=300" \
    > /usr/local/etc/php/conf.d/uploads.ini

COPY . /var/www/html/

# Создаём папку для файлов
RUN mkdir -p /var/www/html/storage && chmod 750 /var/www/html/storage

EXPOSE 80