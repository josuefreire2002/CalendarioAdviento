from django.urls import path

from . import views


urlpatterns = [
    path("", views.inicio, name="inicio"),
    path("login", views.iniciar_sesion, name="adviento_login"),
    path("calendario", views.calendario, name="adviento_calendario"),
    path("logout", views.cerrar_sesion, name="adviento_logout"),
]
