from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import Client
from schemas.client_schemas import ClientCreate, ClientUpdate, ClientOut
from security.dependencies import require_permission
from sqlalchemy.orm import Session
import uuid

router = APIRouter(prefix="/clients", tags=["Clients"])

@router.get("/", response_model=list[ClientOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_clients(db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    List of clients
    """
    return db.query(Client).order_by(Client.name).all()

@router.get("/{client_id}", response_model=ClientOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_client(client_id: int, db: Session = Depends(get_db),
               current_user: dict = Depends(get_current_user)):
    """
    Get a client
    """
    client = db.query(Client).filter(Client.id == client_id).first()
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")
    return client

@router.post("/", response_model=ClientOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def create_client(data: ClientCreate, db: Session = Depends(get_db),
                  current_user: dict = Depends(get_current_user)):
    """
    Create a client
    """
    new_client = Client(
        id_hash = str(uuid.uuid4()),
        name = data.name,
        plan = data.plan,
        api_key = data.api_key or str(uuid.uuid4()),
        is_default = data.is_default,
        created_at = datetime.now(timezone.utc),
        creation_user = current_user[PATH_EMAIL_TOKEN],
        status = 1,
    )
    db.add(new_client)
    db.commit()
    db.refresh(new_client)
    return new_client

@router.put("/{client_id}", response_model=ClientOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def update_client(client_id: int,
                  data: ClientUpdate,
                  db: Session = Depends(get_db),
                  current_user: dict = Depends(get_current_user)):
    """
    Update a client
    """
    client = db.query(Client).filter(Client.id == client_id).first()
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    for field, value in data.dict(exclude_unset=True).items():
        setattr(client, field, value)
    client.updated_at = datetime.now(timezone.utc)
    client.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    db.refresh(client)
    return client

@router.delete("/{client_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def delete_client(client_id: int,
                  db: Session = Depends(get_db),
                  current_user: dict = Depends(get_current_user)):
    """
    Delete a client
    """
    client = db.query(Client).filter(Client.id == client_id).first()
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    client.status = 0
    client.updated_at = datetime.now(timezone.utc)
    client.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Client deleted successfully"}


@router.post("/client-recovery/{client_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def delete_client(client_id: int,
                  db: Session = Depends(get_db),
                  current_user: dict = Depends(get_current_user)):
    """
    Recovery a client
    """
    client = db.query(Client).filter(Client.id == client_id).first()
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    client.status = 1
    client.updated_at = datetime.now(timezone.utc)
    client.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Client recovered successfully"}