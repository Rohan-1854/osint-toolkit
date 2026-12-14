web: APP_ENV=${APP_ENV:-production} gunicorn --bind 0.0.0.0:$PORT --workers ${WEB_CONCURRENCY:-2} --worker-class gthread --threads 8 --timeout 120 --access-logfile - app:app
