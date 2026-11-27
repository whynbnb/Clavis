#!/usr/bin/env swift

// Generates Clavis's macOS app icon.
//
// The mark is a classic side-view key with a check-shaped keyhole: Clavis is
// an SSH key agent, and every signature is confirmed locally. A pale mint
// background keeps the icon light and friendly, while the teal key and its
// white check stay readable at 16 pt.
//
// Usage:
//   swift Tools/GenerateAppIcon.swift
//
// Writes a 1024 pt master plus every macOS AppIcon size into
// Clavis/Resources/Assets.xcassets/AppIcon.appiconset, and refreshes
// Contents.json. The Xcode project already references that asset catalog.

import AppKit
import CoreGraphics
import Foundation

// MARK: - Configuration

let canvas: CGFloat = 1024
let tileInset: CGFloat = 100
let tileRadius: CGFloat = 185

enum Palette {
    static let top = CGColor(srgbRed: 0.957, green: 0.996, blue: 0.988, alpha: 1)
    static let bottom = CGColor(srgbRed: 0.831, green: 0.957, blue: 0.918, alpha: 1)
    static let keyTop = CGColor(srgbRed: 0.361, green: 0.851, blue: 0.784, alpha: 1)
    static let keyBottom = CGColor(srgbRed: 0.043, green: 0.600, blue: 0.584, alpha: 1)
    static let check = CGColor(srgbRed: 0.035, green: 0.506, blue: 0.431, alpha: 1)
}

// MARK: - Drawing

func roundedRect(_ rect: CGRect, radius: CGFloat) -> CGPath {
    CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
}

func linearGradient(_ context: CGContext,
                    from start: CGPoint,
                    to end: CGPoint,
                    colors: [CGColor],
                    locations: [CGFloat]) {
    guard let gradient = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB),
                                    colors: colors as CFArray,
                                    locations: locations) else { return }
    context.drawLinearGradient(gradient, start: start, end: end,
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
}

func radialGradient(_ context: CGContext,
                    center: CGPoint,
                    radius: CGFloat,
                    colors: [CGColor],
                    locations: [CGFloat],
                    blend: CGBlendMode = .normal) {
    guard let gradient = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB),
                                    colors: colors as CFArray,
                                    locations: locations) else { return }
    context.saveGState()
    context.setBlendMode(blend)
    context.drawRadialGradient(gradient,
                               startCenter: center, startRadius: 0,
                               endCenter: center, endRadius: radius,
                               options: [])
    context.restoreGState()
}

/// The key silhouette follows a classic side view: a solid round bow on the
/// right and a pointed, notched bit on the left.
func keyPath() -> CGPath {
    let path = CGMutablePath()

    // Bow
    path.addEllipse(in: CGRect(x: 622 - 148, y: 512 - 148, width: 296, height: 296))

    // Shaft and bit as one clockwise outline, so the join has no seam.
    path.move(to: CGPoint(x: 294, y: 464))
    path.addLine(to: CGPoint(x: 622, y: 464))
    path.addLine(to: CGPoint(x: 622, y: 560))
    path.addLine(to: CGPoint(x: 434, y: 560))
    path.addLine(to: CGPoint(x: 434, y: 600))
    path.addLine(to: CGPoint(x: 294, y: 600))
    path.addLine(to: CGPoint(x: 254, y: 532))
    path.closeSubpath()

    return path
}

func approvalCheckPath() -> CGPath {
    let check = CGMutablePath()
    check.move(to: CGPoint(x: 582, y: 512))
    check.addLine(to: CGPoint(x: 610, y: 540))
    check.addLine(to: CGPoint(x: 660, y: 484))
    return check
}

func bitNotchPaths() -> [CGPath] {
    func notch(_ left: CGFloat, _ apex: CGFloat, _ right: CGFloat) -> CGPath {
        let path = CGMutablePath()
        path.move(to: CGPoint(x: left, y: 600))
        path.addLine(to: CGPoint(x: apex, y: 570))
        path.addLine(to: CGPoint(x: right, y: 600))
        path.closeSubpath()
        return path
    }
    return [notch(312, 329, 346), notch(372, 389, 406)]
}

/// Draws the key on a transparent layer so the keyhole and bit notches can be
/// punched out cleanly without clearing the background behind them.
func renderKeyLayer(size: CGFloat) -> CGImage? {
    guard let space = CGColorSpace(name: CGColorSpace.sRGB),
          let context = CGContext(data: nil,
                                  width: Int(size), height: Int(size),
                                  bitsPerComponent: 8, bytesPerRow: 0,
                                  space: space,
                                  bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
        return nil
    }
    let scale = size / canvas
    context.scaleBy(x: scale, y: scale)
    context.translateBy(x: 0, y: canvas)
    context.scaleBy(x: 1, y: -1)
    context.translateBy(x: 512, y: 512)
    context.scaleBy(x: 1.21, y: 1.21)
    context.translateBy(x: -512, y: -512)
    context.interpolationQuality = .high

    let key = keyPath()

    // Ambient shadow beneath the key.
    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: 14),
                      blur: 30,
                      color: CGColor(srgbRed: 0.02, green: 0.30, blue: 0.27, alpha: 0.16))
    context.addPath(key)
    context.setFillColor(Palette.keyTop)
    context.fillPath()
    context.restoreGState()

    // Teal key with a soft top light.
    context.saveGState()
    context.addPath(key)
    context.clip()
    linearGradient(context,
                   from: CGPoint(x: 512, y: 340),
                   to: CGPoint(x: 512, y: 680),
                   colors: [Palette.keyTop, Palette.keyBottom],
                   locations: [0, 1])
    radialGradient(context,
                   center: CGPoint(x: 600, y: 430),
                   radius: 320,
                   colors: [CGColor(srgbRed: 0.78, green: 1, blue: 0.97, alpha: 0.42),
                            CGColor(srgbRed: 0.78, green: 1, blue: 0.97, alpha: 0)],
                   locations: [0, 1])
    context.restoreGState()

    let check = approvalCheckPath()
    let hole = check.copy(strokingWithWidth: 28, lineCap: .round,
                          lineJoin: .round, miterLimit: 10)
    let lip = check.copy(strokingWithWidth: 34, lineCap: .round,
                         lineJoin: .round, miterLimit: 10)

    // Soft highlight around the check-shaped keyhole.
    context.saveGState()
    context.addPath(lip)
    context.setFillColor(CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.20))
    context.fillPath()
    context.restoreGState()

    // Punch the check-shaped keyhole and the bit notches.
    context.saveGState()
    context.setBlendMode(.destinationOut)
    context.addPath(hole)
    context.setFillColor(CGColor(srgbRed: 0, green: 0, blue: 0, alpha: 1))
    context.fillPath()
    for path in bitNotchPaths() {
        context.addPath(path)
        context.fillPath()
    }
    context.restoreGState()

    return context.makeImage()
}

func renderIcon(size: CGFloat) -> CGImage? {
    guard let space = CGColorSpace(name: CGColorSpace.sRGB),
          let context = CGContext(data: nil,
                                  width: Int(size), height: Int(size),
                                  bitsPerComponent: 8, bytesPerRow: 0,
                                  space: space,
                                  bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
        return nil
    }

    // Work in a top-left origin, 1024 pt coordinate system.
    let scale = size / canvas
    context.scaleBy(x: scale, y: scale)
    context.translateBy(x: 0, y: canvas)
    context.scaleBy(x: 1, y: -1)
    context.setAllowsAntialiasing(true)
    context.setShouldAntialias(true)
    context.interpolationQuality = .high

    let iconRect = CGRect(x: tileInset, y: tileInset,
                          width: canvas - tileInset * 2,
                          height: canvas - tileInset * 2)
    let iconPath = roundedRect(iconRect, radius: tileRadius)

    // Airy mint background.
    context.saveGState()
    context.addPath(iconPath)
    context.clip()
    linearGradient(context,
                   from: CGPoint(x: 512, y: 100),
                   to: CGPoint(x: 512, y: 924),
                   colors: [Palette.top, Palette.bottom],
                   locations: [0, 1])

    // Sunlight from the upper left, a warm hint at the lower right.
    radialGradient(context,
                   center: CGPoint(x: 300, y: 230),
                   radius: 620,
                   colors: [CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.75),
                            CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 0)],
                   locations: [0, 1])
    radialGradient(context,
                   center: CGPoint(x: 820, y: 850),
                   radius: 420,
                   colors: [CGColor(srgbRed: 1, green: 0.855, blue: 0.745, alpha: 0.34),
                            CGColor(srgbRed: 1, green: 0.855, blue: 0.745, alpha: 0)],
                   locations: [0, 1])
    context.restoreGState()

    // A hairline edge keeps the pale tile defined on white desktops.
    context.saveGState()
    context.addPath(roundedRect(iconRect.insetBy(dx: 1, dy: 1), radius: tileRadius - 1))
    context.setStrokeColor(CGColor(srgbRed: 0.055, green: 0.545, blue: 0.510, alpha: 0.12))
    context.setLineWidth(2)
    context.strokePath()
    context.restoreGState()

    // Inner rim highlight.
    context.saveGState()
    context.addPath(roundedRect(iconRect.insetBy(dx: 3, dy: 3), radius: tileRadius - 3))
    context.setStrokeColor(CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.48))
    context.setLineWidth(2.5)
    context.strokePath()
    context.restoreGState()

    // Composite the key (including its shadow) over the background.
    if let keyLayer = renderKeyLayer(size: canvas) {
        context.saveGState()
        context.addPath(iconPath)
        context.clip()
        context.translateBy(x: 0, y: canvas)
        context.scaleBy(x: 1, y: -1)
        context.draw(keyLayer, in: CGRect(x: 0, y: 0, width: canvas, height: canvas))
        context.restoreGState()
    }

    return context.makeImage()
}

// MARK: - Output

func pngData(for image: CGImage) -> Data? {
    let representation = NSBitmapImageRep(cgImage: image)
    representation.size = NSSize(width: image.width, height: image.height)
    return representation.representation(using: .png, properties: [:])
}

let fileManager = FileManager.default
let scriptURL = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
let repositoryRoot = scriptURL
    .deletingLastPathComponent() // Tools
    .deletingLastPathComponent() // repository
let assetDirectory = repositoryRoot
    .appendingPathComponent("Clavis/Resources/Assets.xcassets/AppIcon.appiconset")

let master = renderIcon(size: canvas)
guard let master, let masterData = pngData(for: master) else {
    FileHandle.standardError.write(Data("Failed to render the icon master.\n".utf8))
    exit(1)
}

try fileManager.createDirectory(at: assetDirectory, withIntermediateDirectories: true)

struct IconSlot {
    let size: Int
    let scale: Int
    let fileName: String
}

let slots: [IconSlot] = [
    .init(size: 16, scale: 1, fileName: "icon_16x16.png"),
    .init(size: 16, scale: 2, fileName: "icon_16x16@2x.png"),
    .init(size: 32, scale: 1, fileName: "icon_32x32.png"),
    .init(size: 32, scale: 2, fileName: "icon_32x32@2x.png"),
    .init(size: 128, scale: 1, fileName: "icon_128x128.png"),
    .init(size: 128, scale: 2, fileName: "icon_128x128@2x.png"),
    .init(size: 256, scale: 1, fileName: "icon_256x256.png"),
    .init(size: 256, scale: 2, fileName: "icon_256x256@2x.png"),
    .init(size: 512, scale: 1, fileName: "icon_512x512.png"),
    .init(size: 512, scale: 2, fileName: "icon_512x512@2x.png"),
]

// Remove stale images from earlier generations.
for entry in (try? fileManager.contentsOfDirectory(at: assetDirectory,
                                                   includingPropertiesForKeys: nil)) ?? [] {
    if entry.pathExtension == "png" {
        try? fileManager.removeItem(at: entry)
    }
}

for slot in slots {
    let pixels = slot.size * slot.scale
    let output: CGImage?
    if pixels == Int(canvas) {
        output = master
    } else if let scaledContext = CGContext(data: nil,
                                             width: pixels, height: pixels,
                                             bitsPerComponent: 8, bytesPerRow: 0,
                                             space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                             bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) {
        scaledContext.interpolationQuality = .high
        scaledContext.draw(master, in: CGRect(x: 0, y: 0, width: pixels, height: pixels))
        output = scaledContext.makeImage()
    } else {
        output = nil
    }

    guard let output, let data = pngData(for: output) else {
        FileHandle.standardError.write(Data("Failed to render \(slot.fileName).\n".utf8))
        exit(1)
    }
    try data.write(to: assetDirectory.appendingPathComponent(slot.fileName))
}

let contents = """
{
  "images" : [
    {
      "filename" : "icon_16x16.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "16x16"
    },
    {
      "filename" : "icon_16x16@2x.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "16x16"
    },
    {
      "filename" : "icon_32x32.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "32x32"
    },
    {
      "filename" : "icon_32x32@2x.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "32x32"
    },
    {
      "filename" : "icon_128x128.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "128x128"
    },
    {
      "filename" : "icon_128x128@2x.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "128x128"
    },
    {
      "filename" : "icon_256x256.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "256x256"
    },
    {
      "filename" : "icon_256x256@2x.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "256x256"
    },
    {
      "filename" : "icon_512x512.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "512x512"
    },
    {
      "filename" : "icon_512x512@2x.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "512x512"
    }
  ],
  "info" : {
    "author" : "xcode",
    "version" : 1
  }
}

"""
try contents.write(to: assetDirectory.appendingPathComponent("Contents.json"),
                   atomically: true, encoding: .utf8)

// A preview outside the asset catalog, handy when reviewing the design.
try masterData.write(to: repositoryRoot.appendingPathComponent("Tools/AppIcon-preview.png"))

print("Wrote \(slots.count) icon sizes to \(assetDirectory.path)")
print("Preview: \(repositoryRoot.appendingPathComponent("Tools/AppIcon-preview.png").path)")
