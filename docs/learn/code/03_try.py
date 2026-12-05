from hwntools import SafetyError, UBoot
from lab import device

ub = UBoot(device())
ub.interrupt()
ub.setenv("bootdelay", "0")
print(ub.getenv("bootdelay"))
try:
    ub.saveenv()
except SafetyError as exc:
    print("refused:", exc)
