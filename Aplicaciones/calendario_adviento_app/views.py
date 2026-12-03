from datetime import date
from urllib.parse import urlsplit

from django.http import HttpResponse
from django.middleware.csrf import rotate_token
from django.shortcuts import render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_POST, require_safe

from .calendar_runtime import RATE_WINDOW, SESSION_SECONDS, CalendarAccess, TooManyAttempts


calendar_access = CalendarAccess()
content_policy = (
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
    "style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
    "img-src 'self' data: https:; script-src 'unsafe-inline' https://cdn.jsdelivr.net"
)


def page(request, template, status=200, error="", preview=False):
    response = render(request, template, {"error": error, "calendar_preview": preview}, status=status)
    policy = content_policy
    if template == "calendario.html":
        policy += "; frame-src https://www.youtube-nocookie.com"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = policy
    return response


def redirect_to(route):
    return HttpResponse(status=303, headers={"Location": reverse(route)})


def cookie_name(request):
    return "__Host-elisa_session" if request.is_secure() else "elisa_session"


def current_token(request):
    return request.COOKIES.get(cookie_name(request), "")


def local_preview(request):
    if request.GET.get("preview") != "true" or request.is_secure():
        return False
    host = urlsplit(f"//{request.get_host()}").hostname
    return (host in {"127.0.0.1", "localhost", "::1"}
            and request.META.get("REMOTE_ADDR") in {"127.0.0.1", "::1"}
            and not request.headers.get("Forwarded")
            and not request.headers.get("X-Forwarded-For"))


@never_cache
@require_safe
def inicio(request):
    if calendar_access.is_active(current_token(request)):
        return redirect_to("adviento_calendario")
    return page(request, "inicio.html")


@never_cache
@require_POST
@csrf_protect
def iniciar_sesion(request):
    if calendar_access.is_active(current_token(request)):
        return redirect_to("adviento_calendario")
    users = request.POST.getlist("usuario")
    dates = request.POST.getlist("fecha")
    try:
        if len(users) != 1 or len(dates) != 1 or len(users[0]) > 64 or len(dates[0]) != 10:
            raise ValueError
        if date.fromisoformat(dates[0]).isoformat() != dates[0]:
            raise ValueError
    except ValueError:
        return page(request, "inicio.html", 400, "Escribe tu usuario y selecciona una fecha válida.")

    try:
        token = calendar_access.sign_in(users[0], dates[0])
    except TooManyAttempts:
        response = page(request, "inicio.html", 429, "Demasiados intentos. Espera un minuto y vuelve a intentarlo.")
        response.headers["Retry-After"] = str(RATE_WINDOW)
        return response
    if token is None:
        return page(request, "inicio.html", 401, "El usuario o la fecha de acceso no son correctos.")

    rotate_token(request)
    response = redirect_to("adviento_calendario")
    response.set_cookie(cookie_name(request), token, max_age=SESSION_SECONDS, path="/",
                        secure=request.is_secure(), httponly=True, samesite="Lax")
    return response


@never_cache
@require_safe
def calendario(request):
    if not calendar_access.is_active(current_token(request)):
        return redirect_to("inicio")
    return page(request, "calendario.html", preview=local_preview(request))


@never_cache
@require_POST
@csrf_protect
def cerrar_sesion(request):
    calendar_access.sign_out(current_token(request))
    response = redirect_to("inicio")
    response.delete_cookie(cookie_name(request), path="/", samesite="Lax")
    return response
