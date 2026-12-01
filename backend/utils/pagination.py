def paginate_query(query, page: int = 1, per_page: int = 20, max_per_page: int = 100) -> dict:
    safe_page = max(1, page)
    safe_per_page = min(max(1, per_page), max_per_page)
    pagination = query.paginate(page=safe_page, per_page=safe_per_page, error_out=False)
    return {
        "items": [item.to_dict() for item in pagination.items],
        "pagination": {
            "page": pagination.page,
            "per_page": pagination.per_page,
            "total": pagination.total,
            "pages": pagination.pages,
            "has_next": pagination.has_next,
            "has_prev": pagination.has_prev,
        },
    }
