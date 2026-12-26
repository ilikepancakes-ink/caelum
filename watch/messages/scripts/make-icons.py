#!/usr/bin/env python3
"""Render the watch app's bitmap icons.

No Figma in this repo, so the icons are drawn here at four times
their final size and downscaled, which is what gives the edges
their anti-aliasing. White on black: the loader flattens alpha
onto black, and every surface these sit on is black or near it.
Run from anywhere; output lands in ../bitmaps/.
"""
import pathlib
from PIL import Image, ImageDraw

S = 4          # supersampling factor
SIZE = 40      # final icon size in pixels
OUT = pathlib.Path(__file__).resolve().parent.parent / "bitmaps"


def canvas():
    return Image.new("RGB", (SIZE * S, SIZE * S), (0, 0, 0))


def save(img, name):
    img.resize((SIZE, SIZE), Image.LANCZOS).save(OUT / name)
    print(name)


def mic():
    img = canvas(); d = ImageDraw.Draw(img); u = S
    # capsule
    d.rounded_rectangle([15*u, 4*u, 25*u, 24*u], radius=5*u, fill=(255, 255, 255))
    # cradle arc
    d.arc([9*u, 10*u, 31*u, 30*u], start=0, end=180, fill=(255, 255, 255), width=3*u)
    # stem and foot
    d.rectangle([18.5*u, 29*u, 21.5*u, 34*u], fill=(255, 255, 255))
    d.rounded_rectangle([13*u, 34*u, 27*u, 37*u], radius=1.5*u, fill=(255, 255, 255))
    save(img, "mic.png")


def lock():
    img = canvas(); d = ImageDraw.Draw(img); u = S
    # shackle
    d.arc([11*u, 4*u, 29*u, 24*u], start=180, end=360, fill=(255, 255, 255), width=4*u)
    d.rectangle([11*u, 13*u, 15*u, 20*u], fill=(255, 255, 255))
    d.rectangle([25*u, 13*u, 29*u, 20*u], fill=(255, 255, 255))
    # body
    d.rounded_rectangle([8*u, 18*u, 32*u, 37*u], radius=4*u, fill=(255, 255, 255))
    # keyhole
    d.ellipse([17*u, 23*u, 23*u, 29*u], fill=(0, 0, 0))
    d.polygon([(18.6*u, 27*u), (21.4*u, 27*u), (22.4*u, 33*u), (17.6*u, 33*u)], fill=(0, 0, 0))
    save(img, "lock.png")


def reply():
    img = canvas(); d = ImageDraw.Draw(img); u = S
    # curved arrow pointing left
    d.arc([12*u, 8*u, 36*u, 32*u], start=90, end=270, fill=(255, 255, 255), width=4*u)
    d.rectangle([20*u, 6*u, 34*u, 10*u], fill=(255, 255, 255))
    d.polygon([(4*u, 20*u), (16*u, 10*u), (16*u, 30*u)], fill=(255, 255, 255))
    save(img, "reply.png")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    mic(); lock(); reply()
