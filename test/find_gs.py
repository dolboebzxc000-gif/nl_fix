import sys
data=open(sys.argv[1],"rb").read()
pat=bytes.fromhex("65488b042558000000")
n=0;s=0
while True:
    i=data.find(pat,s)
    if i<0: break
    print(hex(i)); n+=1; s=i+1
print("count",n)
