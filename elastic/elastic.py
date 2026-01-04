from elasticsearch import Elasticsearch
from elastic_transport import ObjectApiResponse

class ElasticCommunicator:
    def __init__(self, host: str, api_key: str):
        self.client = Elasticsearch(
            host,
            api_key=api_key
        )

    def update_document(self, index_name, document_id, document):
        return self.client.update(index=index_name, id=document_id, body=document)

    def add_document(self, index_name, document) -> ObjectApiResponse:
        return self.client.index(index=index_name, body=document)

    def get_document(self, index_name, document_id) -> ObjectApiResponse:
        return self.client.get(index=index_name, id=document_id)

    def search(self, index_name, query, size=100) -> ObjectApiResponse:
        return self.client.search(index=index_name, query=query, size=size)