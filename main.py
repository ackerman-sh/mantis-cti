import os
import uvicorn
from dotenv import load_dotenv

if __name__ == "__main__":
    # Load environment variables from .env file
    load_dotenv()
    
    # Defaults applied if .env is missing/incomplete
    host = os.environ.get("MANTIS_HOST", "127.0.0.1")
    port = int(os.environ.get("MANTIS_PORT", 8787))
    
    print(f"[*] Starting MANTIS-CTI API Server on http://{host}:{port}")
    
    # Run the FastAPI app defined in src.mantis_cti.api_server:app
    uvicorn.run(
        "mantis_cti.api_server:app", 
        host=host, 
        port=port, 
        reload=True  # Helpful for development
    )
