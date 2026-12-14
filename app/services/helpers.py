from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from app.database import Session
from app.clock import utcnow

from app.models import Category
from app.security import get_current_user, get_csrf_token


def slugify(value: str) -> str:
    value = value.lower().strip()
    value = re.sub(r"[^a-z0-9\s-]", "", value)
    value = re.sub(r"[\s-]+", "-", value).strip("-")
    return value or "konten"


def render_page(
    templates: Jinja2Templates,
    request: Request,
    template_name: str,
    session: Session,
    **context: Any,
) -> HTMLResponse:
    current_user = get_current_user(request, session)
    categories = session.query(Category).order_by(Category.name).all()
    base_context = {
        "request": request,
        "current_user": current_user,
        "csrf_token": get_csrf_token(request),
        "categories": categories,
        "now": utcnow(),
    }
    response_status = context.pop("response_status", 200)
    base_context.update(context)
    return templates.TemplateResponse(request=request, name=template_name, context=base_context, status_code=response_status)
