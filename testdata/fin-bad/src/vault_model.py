from sqlalchemy import Column, String, LargeBinary

class Document(Base):
    __tablename__ = "documents"
    id = Column(String, primary_key=True)
    ciphertext = Column(LargeBinary)
    data_key = Column(LargeBinary)
