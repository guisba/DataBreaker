from __future__ import annotations
import hashlib, struct
from pathlib import Path
from .base import FormatHandler
from ..models import CleanMode, Confidence, Finding, NormalizationProfile, PrivacyImpact
from ..explanations import explain, privacy_for

# RIFF chunks that carry only metadata. Mutagen handles ID3 inside WAV files but none of these.
WAV_METADATA={b"bext":"Broadcast metadata",b"iXML":"iXML recording metadata",b"axml":"XML metadata",b"_PMX":"XMP metadata",b"cart":"Radio cart metadata"}

def _wav_chunks(data:bytes):
    if data[:4]!=b"RIFF" or data[8:12]!=b"WAVE": raise ValueError("Unsupported WAV structure")
    pos=12
    while pos+8<=len(data):
        size=struct.unpack("<I",data[pos+4:pos+8])[0]; end=pos+8+size
        if end>len(data): raise ValueError("Truncated WAV chunk")
        yield data[pos:pos+4],data[pos+8:end],data[pos:end+(size&1)]
        pos=end+(size&1)

def _is_wav_metadata(kind:bytes,payload:bytes)->bool:
    return kind in WAV_METADATA or (kind==b"LIST" and payload[:4]==b"INFO")

class AudioHandler(FormatHandler):
    formats=("mp3","flac","ogg","wav")
    def scan(self,path):
        findings=[];warnings=[]
        try:
            from mutagen import File
            from mutagen.apev2 import APEv2, APENoHeaderError
            from mutagen.mp3 import MP3
            from mutagen.wave import WAVE
            obj=File(path,easy=False)
            if obj is None: raise ValueError("Unsupported audio structure")
            tags=getattr(obj,"tags",None)
            if tags:
                for key,val in list(tags.items())[:1000]:
                    text=str(val)
                    category="audio metadata"
                    if key.startswith(("PRIV","UFID")): category="unique/private identifier"
                    findings.append(Finding(str(key),str(key),text[:16384],"audio tag",category,privacy_for(str(key),text),Confidence.CONFIRMED,explain(str(key)),True))
            if isinstance(obj,WAVE):
                for kind,payload,_ in _wav_chunks(path.read_bytes()):
                    if _is_wav_metadata(kind,payload):
                        text=payload.replace(b"\x00",b" ").decode("utf-8","replace").strip()[:16384]; label=WAV_METADATA.get(kind,"RIFF INFO tags")
                        findings.append(Finding(label,kind.decode("latin1"),text,"WAV chunk","audio metadata",PrivacyImpact.HIGH,Confidence.CONFIRMED,"Recorder, author, date or software details stored next to the audio.",True))
            if isinstance(obj,MP3):
                try: ape=APEv2(path)
                except APENoHeaderError: ape={}
                for key,val in list(ape.items())[:1000]:
                    findings.append(Finding(str(key),f"APE:{key}",str(val)[:16384],"APEv2 tag","audio metadata",privacy_for(str(key),str(val)),Confidence.CONFIRMED,explain(str(key)),True))
            warnings.append("Cover artwork is metadata-like but may be meaningful user content; DataBreaker does not remove embedded artwork by default.")
            # Hash audio payload heuristically: full file is used when frame-aware hashing is unavailable.
            return findings,warnings,hashlib.sha256(path.read_bytes()).hexdigest()
        except Exception as exc:return findings,[f"Audio parser warning: {exc}"],hashlib.sha256(path.read_bytes()).hexdigest()
    def clean(self,source,destination,mode,profile,options=None):
        destination.write_bytes(source.read_bytes())
        from mutagen import File
        from mutagen.apev2 import delete as delete_ape
        from mutagen.mp3 import MP3
        from mutagen.wave import WAVE
        obj=File(destination,easy=False)
        if obj is None: raise ValueError("Unsupported audio structure")
        obj.delete();
        if hasattr(obj,"save"): obj.save()
        if isinstance(obj,MP3): delete_ape(destination)
        if isinstance(obj,WAVE):
            body=b"".join(raw for kind,payload,raw in _wav_chunks(destination.read_bytes()) if not _is_wav_metadata(kind,payload))
            destination.write_bytes(b"RIFF"+struct.pack("<I",len(body)+4)+b"WAVE"+body)
        return ["Audio tags were removed without transcoding the audio stream; embedded artwork behavior depends on the container and is verified by rescan."]
    def validate(self,path):
        try:
            from mutagen import File
            return (File(path,easy=False) is not None,"Audio container parsed by Mutagen")
        except Exception as exc:return False,str(exc)
